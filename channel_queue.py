"""Local, SQLite-backed *manual* channel scan queue (four videos per approval).

No OAuth tokens are stored here. These records contain YouTube comment content and
are intended for local development only. Reset a queue to delete its records.
"""
from __future__ import annotations

import json
from contextlib import contextmanager
import secrets
import sqlite3
import os
from datetime import datetime, timezone, timedelta
from pathlib import Path
from extra_filters import normalized

DATA_DIR = Path(os.environ.get('SPAMSHIELD_DATA_DIR', str(Path(__file__).resolve().parent / 'private_data'))).resolve()
DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
DATABASE = DATA_DIR / 'spamshield_queue.sqlite3'
BATCH_SIZE = 4


@contextmanager
def connect():
    cx = sqlite3.connect(DATABASE, timeout=30)
    cx.row_factory = sqlite3.Row
    cx.execute('PRAGMA foreign_keys=ON')
    cx.execute('PRAGMA busy_timeout=15000')
    cx.execute('PRAGMA journal_mode=WAL')
    cx.executescript('''
    CREATE TABLE IF NOT EXISTS jobs (
      id TEXT PRIMARY KEY, account_id TEXT NOT NULL, channel_id TEXT NOT NULL,
      uploads_id TEXT NOT NULL, mode TEXT NOT NULL, search TEXT NOT NULL,
      options_json TEXT NOT NULL, next_page_token TEXT, discovery_done INTEGER NOT NULL DEFAULT 0,
      expected_videos INTEGER NOT NULL DEFAULT 0, batch_number INTEGER NOT NULL DEFAULT 0,
      state TEXT NOT NULL DEFAULT 'ready', created_at TEXT NOT NULL, scan_started_at TEXT
    );
    CREATE TABLE IF NOT EXISTS videos (
      job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
      video_id TEXT NOT NULL, title TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending', batch_number INTEGER NOT NULL DEFAULT 0,
      error TEXT NOT NULL DEFAULT '', fetched INTEGER NOT NULL DEFAULT 0,
      truncated INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY(job_id, video_id)
    );
    CREATE TABLE IF NOT EXISTS comments (
      job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
      comment_id TEXT NOT NULL, video_id TEXT NOT NULL,
      batch_number INTEGER NOT NULL, author_id TEXT NOT NULL,
      author TEXT NOT NULL, body TEXT NOT NULL, normalized_body TEXT NOT NULL,
      published_at TEXT NOT NULL, base_flagged INTEGER NOT NULL DEFAULT 0,
      base_reason TEXT NOT NULL, duplicate_count INTEGER NOT NULL DEFAULT 0,
      retro_pending INTEGER NOT NULL DEFAULT 0,
      held INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY(job_id, comment_id)
    );
    CREATE INDEX IF NOT EXISTS duplicate_index ON comments(job_id,author_id,normalized_body);
    ''')
    # Database from older beta releases may lack this column.
    if 'scan_started_at' not in [r[1] for r in cx.execute('PRAGMA table_info(jobs)')]:
        cx.execute('ALTER TABLE jobs ADD COLUMN scan_started_at TEXT')
    cx.commit()
    try:
        yield cx
        cx.commit()
    except Exception:
        cx.rollback()
        raise
    finally:
        cx.close()


def current_job(cx, account_id: str, channel_id: str):
    return cx.execute('''SELECT * FROM jobs WHERE account_id=? AND channel_id=?
                      ORDER BY created_at DESC LIMIT 1''', (account_id, channel_id)).fetchone()


def create_job(cx, account_id: str, channel_id: str, uploads_id: str,
               mode: str, search: str, options: dict) -> str:
    if current_job(cx, account_id, channel_id):
        raise ValueError('A channel scan already exists. Finish it or clear it before starting another.')
    job_id = secrets.token_urlsafe(18)
    cx.execute('''INSERT INTO jobs(id,account_id,channel_id,uploads_id,mode,search,options_json,created_at)
                  VALUES (?,?,?,?,?,?,?,?)''', (
        job_id, account_id, channel_id, uploads_id, mode, search,
        json.dumps(options, ensure_ascii=False), datetime.now(timezone.utc).isoformat()))
    cx.commit()
    return job_id


def add_playlist_page(cx, job_id: str, response: dict) -> int:
    added = 0
    for v in response.get('items', []):
        vid = ((v.get('contentDetails') or {}).get('videoId') or
               ((v.get('snippet') or {}).get('resourceId') or {}).get('videoId'))
        if not vid or len(vid) != 11:
            continue
        title = ((v.get('snippet') or {}).get('title') or 'Untitled')[:200]
        cx.execute('''INSERT OR IGNORE INTO videos(job_id,video_id,title) VALUES(?,?,?)''', (job_id, vid, title))
        added += cx.execute('SELECT changes()').fetchone()[0]
    cx.execute('''UPDATE jobs SET next_page_token=?,discovery_done=?,expected_videos=? WHERE id=?''', (
        response.get('nextPageToken'), int(not response.get('nextPageToken')),
        int((response.get('pageInfo') or {}).get('totalResults') or 0), job_id))
    cx.commit()
    return added


def pending_videos(cx, job_id: str):
    return cx.execute('''SELECT * FROM videos WHERE job_id=? AND status='pending'
                      ORDER BY rowid LIMIT ?''', (job_id, BATCH_SIZE)).fetchall()


def all_videos_done(cx, job_id: str) -> bool:
    job = cx.execute('SELECT discovery_done FROM jobs WHERE id=?', (job_id,)).fetchone()
    pending = cx.execute("SELECT COUNT(*) FROM videos WHERE job_id=? AND status='pending'", (job_id,)).fetchone()[0]
    return bool(job and job['discovery_done'] and not pending)


def record_batch(cx, job_id: str, processed: list[dict]) -> int:
    """Commit one four-video batch atomically, then flag all exact duplicates.

    processed entries are {video_id, rows, error, truncated}. Rows come from
    the ORIGINAL filter adapter with any selected extra rules. This function
    never performs any YouTube moderation request.
    """
    job = cx.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
    if not job or job['state'] != 'scanning':
        raise ValueError('Batch was not claimed for scanning.')
    if not (1 <= len(processed) <= BATCH_SIZE):
        raise ValueError('A batch must contain between one and four videos.')
    number = int(job['batch_number']) + 1
    try:
        for video in processed:
            vid = video['video_id']
            current = cx.execute('''UPDATE videos SET status=?,batch_number=?,error=?,fetched=?,truncated=?
                                    WHERE job_id=? AND video_id=? AND status='pending' ''',
                                 ('skipped' if video.get('error') else 'scanned',number,
                                  str(video.get('error') or '')[:350], len(video.get('rows') or []),
                                  int(bool(video.get('truncated'))), job_id, vid))
            if current.rowcount != 1:
                raise ValueError('Video does not belong to the pending queue.')
            for r in video.get('rows') or []:
                author_id = str(r.get('author_id') or '')
                full_body = str(r.get('text') or '')
                body = full_body[:5000]
                # Owner/unknown/whitelisted rows may still have original matches;
                # never match them for duplicates.
                eligible = bool(author_id and author_id != job['channel_id'] and
                    not str(r.get('reason','')).startswith(('Whitelisted','Trusted author')))
                key = normalized(full_body) if eligible else ''
                cx.execute('''INSERT INTO comments
                    (job_id,comment_id,video_id,batch_number,author_id,author,body,normalized_body,
                     published_at,base_flagged,base_reason)
                     VALUES(?,?,?,?,?,?,?,?,?,?,?)''', (
                    job_id,str(r['id']),vid,number,author_id,str(r.get('author',''))[:200],
                    body,key,str(r.get('published_at',''))[:50],int(bool(r.get('flagged'))),
                    str(r.get('reason') or 'No filter match')[:1500]))
        if json.loads(job['options_json']).get('general_rules', False):
            # Recalculate across every scanned video. A one-character comment
            # repeated twice is an exact match; empty strings do not count.
            pairs = cx.execute('''SELECT author_id,normalized_body,COUNT(*) AS copies FROM comments
                                   WHERE job_id=? AND author_id<>'' AND normalized_body<>''
                                   GROUP BY author_id,normalized_body HAVING COUNT(*)>=2''', (job_id,)).fetchall()
            for pair in pairs:
                cx.execute('''UPDATE comments SET
                    retro_pending=CASE WHEN batch_number<? AND duplicate_count<2 AND held=0
                                       THEN 1 ELSE retro_pending END,
                    duplicate_count=?
                    WHERE job_id=? AND author_id=? AND normalized_body=?''',
                    (number,int(pair['copies']),job_id,pair['author_id'],pair['normalized_body']))
        cx.execute("UPDATE jobs SET batch_number=?,state='review',scan_started_at=NULL WHERE id=?", (number,job_id))
        cx.commit()
    except Exception:
        cx.rollback()
        raise
    return number


def status(cx, job):
    if not job:
        return None
    jid = job['id']
    all_videos = cx.execute('SELECT COUNT(*) FROM videos WHERE job_id=?',(jid,)).fetchone()[0]
    completed = cx.execute("SELECT COUNT(*) FROM videos WHERE job_id=? AND status<>'pending'",(jid,)).fetchone()[0]
    flagged = cx.execute('''SELECT COUNT(*) FROM comments WHERE job_id=? AND held=0
               AND (base_flagged=1 OR duplicate_count>=2)''', (jid,)).fetchone()[0]
    display_batch=int(job['batch_number'])+(1 if job['state']=='scanning' else 0)
    videos = [dict(r) for r in cx.execute('''SELECT * FROM videos WHERE job_id=? AND batch_number=?
                                             ORDER BY rowid''',(jid,display_batch))]
    rows = []
    if job['state'] == 'review':
        selected = cx.execute('''SELECT * FROM comments WHERE job_id=? AND
            (batch_number=? OR retro_pending=1) ORDER BY batch_number DESC,rowid LIMIT 2500''',
            (jid, job['batch_number'])).fetchall()
        for r in selected:
            d = dict(r)
            duplicate = int(d['duplicate_count'])
            d['flagged'] = bool((d['base_flagged'] or duplicate >= 2) and not d['held'])
            d['reason'] = d['base_reason']
            if duplicate >= 2:
                msg = f'Exact same-account comment repeated {duplicate} times (any length)'
                d['reason'] = (d['reason'] + '; ' if d['base_flagged'] else '') + msg
            rows.append(d)
    return {
        'id':jid, 'state':job['state'],'batch_number':display_batch,
        'completed':completed,'discovered':all_videos,'expected':job['expected_videos'],
        'done':all_videos_done(cx,jid), 'flagged_total':flagged,
        'videos':videos,'rows':rows,'mode':job['mode'],
        'review_count':sum(bool(r['flagged']) for r in rows),
        'retro_count':sum(bool(r['retro_pending']) for r in rows),
    }


def mark_reviewed(cx, job_id: str):
    job = cx.execute('SELECT * FROM jobs WHERE id=?',(job_id,)).fetchone()
    if not job or job['state']!='review':
        raise ValueError('There is no scanned batch awaiting review.')
    cx.execute('UPDATE comments SET retro_pending=0 WHERE job_id=?',(job_id,))
    cx.execute('UPDATE jobs SET state=? WHERE id=?',
        ('complete' if all_videos_done(cx, job_id) else 'ready',job_id))
    cx.commit()


def mark_held(cx, job_id: str, ids: list[str]):
    cx.executemany('''UPDATE comments SET held=1 WHERE job_id=? AND comment_id=?''',
                   [(job_id,x) for x in ids])
    cx.commit()


def clear_job(cx, account_id: str, channel_id: str):
    cx.execute('DELETE FROM jobs WHERE account_id=? AND channel_id=?',(account_id, channel_id))
    cx.commit()


def claim_batch(cx, job_id: str) -> bool:
    """Persist a scan claim BEFORE outgoing HTTP calls. Prevent double POST scans."""
    cx.execute('BEGIN IMMEDIATE')
    changed = cx.execute("UPDATE jobs SET state='scanning',scan_started_at=? WHERE id=? AND state='ready'",
       (datetime.now(timezone.utc).isoformat(),job_id)).rowcount
    cx.commit()
    return bool(changed)

def failed_batch(cx,job_id: str):
    cx.execute("UPDATE jobs SET state='ready',scan_started_at=NULL WHERE id=? AND state='scanning'",(job_id,))
    cx.commit()

def recover_stale(cx, job_id: str, minutes: int=15)->bool:
    limit=(datetime.now(timezone.utc)-timedelta(minutes=minutes)).isoformat()
    job=cx.execute("SELECT * FROM jobs WHERE id=? AND state='scanning' AND scan_started_at<?", (job_id,limit)).fetchone()
    if not job:return False
    cx.execute("UPDATE videos SET status='scheduled' WHERE job_id=? AND status='processing'",(job_id,))
    remaining=cx.execute("SELECT COUNT(*) FROM videos WHERE job_id=? AND status='scheduled'",(job_id,)).fetchone()[0]
    new_state='scanning' if remaining else 'ready'
    cx.execute('UPDATE jobs SET state=?,scan_started_at=? WHERE id=?',(new_state,datetime.now(timezone.utc).isoformat() if remaining else None,job_id))
    cx.commit()
    return True

def purge_old(cx, days:int=28)->int:
    cutoff=(datetime.now(timezone.utc)-timedelta(days=days)).isoformat()
    count=cx.execute('DELETE FROM jobs WHERE created_at<?',(cutoff,)).rowcount
    cx.commit()
    return count


def clear_account(cx, account_id:str):
    cx.execute('DELETE FROM jobs WHERE account_id=?',(account_id,))
    cx.commit()

def schedule_four(cx,job_id:str)->int:
    """Assign exactly the next 1–4 pending videos to this manual batch."""
    job=cx.execute('SELECT * FROM jobs WHERE id=?',(job_id,)).fetchone()
    if not job or job['state']!='scanning':
        raise ValueError('Scan not claimed')
    items=cx.execute("SELECT video_id FROM videos WHERE job_id=? AND status='pending' ORDER BY rowid LIMIT 4",(job_id,)).fetchall()
    num=int(job['batch_number'])+1
    for item in items:
        cx.execute("UPDATE videos SET status='scheduled',batch_number=? WHERE job_id=? AND video_id=? AND status='pending'",(num,job_id,item['video_id']))
    cx.commit()
    return len(items)

def claim_one(cx, job_id:str):
    """Transactional claim of a single video so concurrent requests cannot scan it twice."""
    cx.execute('BEGIN IMMEDIATE')
    job=cx.execute('SELECT * FROM jobs WHERE id=?',(job_id,)).fetchone()
    if not job or job['state']!='scanning':
        cx.rollback();raise ValueError('Batch is not scanning')
    row=cx.execute("SELECT * FROM videos WHERE job_id=? AND status='scheduled' ORDER BY rowid LIMIT 1",(job_id,)).fetchone()
    if row:
        changed=cx.execute("UPDATE videos SET status='processing' WHERE job_id=? AND video_id=? AND status='scheduled'",(job_id,row['video_id'])).rowcount
        if not changed: cx.rollback();raise ValueError('Video already being scanned')
    cx.commit()
    return dict(row) if row else None

def return_one(cx,job_id:str,video_id:str):
    cx.execute("UPDATE videos SET status='scheduled' WHERE job_id=? AND video_id=? AND status='processing'",(job_id,video_id))
    cx.commit()

def record_one(cx,job_id:str,video:dict):
    """Commit one video and its comment matches; no moderation actions."""
    job=cx.execute('SELECT * FROM jobs WHERE id=?',(job_id,)).fetchone()
    if not job or job['state']!='scanning':raise ValueError('Batch not scanning')
    vid=video['video_id']
    number=int(job['batch_number'])+1
    try:
        changed=cx.execute("UPDATE videos SET status=?,error=?,fetched=?,truncated=? WHERE job_id=? AND video_id=? AND status='processing'",(
            'skipped' if video.get('error') else 'scanned',str(video.get('error') or '')[:350],
            len(video.get('rows') or []),int(bool(video.get('truncated'))),job_id,vid)).rowcount
        if changed!=1:raise ValueError('Unexpected video claim state')
        for r in video.get('rows') or []:
            author_id=str(r.get('author_id') or '')
            body=str(r.get('text') or '')
            eligible=bool(author_id and author_id !=job['channel_id'] and
                not str(r.get('reason','')).startswith(('Whitelisted','Trusted author')))
            key=normalized(body) if eligible else ''
            cx.execute('''INSERT INTO comments
              (job_id,comment_id,video_id,batch_number,author_id,author,body,normalized_body,published_at,base_flagged,base_reason)
              VALUES (?,?,?,?,?,?,?,?,?,?,?)''',(
              job_id,str(r['id']),vid,number,author_id,str(r.get('author',''))[:200],body[:5000],key,
              str(r.get('published_at',''))[:50],int(bool(r.get('flagged'))),str(r.get('reason') or 'No filter match')[:1500]))
        cx.commit()
    except Exception:
        cx.rollback();raise

def finish_four(cx,job_id:str)->bool:
    """Move to mandatory REVIEW after all four staged videos are processed."""
    job=cx.execute('SELECT * FROM jobs WHERE id=?',(job_id,)).fetchone()
    if not job or job['state']!='scanning':return False
    remaining=cx.execute("SELECT COUNT(*) FROM videos WHERE job_id=? AND status IN ('scheduled','processing')",(job_id,)).fetchone()[0]
    if remaining:return False
    number=int(job['batch_number'])+1
    if json.loads(job['options_json']).get('general_rules',False):
        pairs=cx.execute('''SELECT author_id,normalized_body,COUNT(*) AS copies FROM comments
           WHERE job_id=? AND author_id<>'' AND normalized_body<>''
           GROUP BY author_id,normalized_body HAVING COUNT(*)>=2''',(job_id,)).fetchall()
        for pair in pairs:
            cx.execute('''UPDATE comments SET retro_pending=CASE WHEN batch_number<? AND duplicate_count<2 AND held=0
                THEN 1 ELSE retro_pending END, duplicate_count=? WHERE job_id=? AND author_id=? AND normalized_body=?''',
                (number,int(pair['copies']),job_id,pair['author_id'],pair['normalized_body']))
    cx.execute("UPDATE jobs SET state='review',batch_number=?,scan_started_at=NULL WHERE id=? AND state='scanning'",(number,job_id))
    cx.commit()
    return True
