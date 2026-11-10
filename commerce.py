"""First-party subscriptions, manually verified payments, and minimal analytics.

No payment credentials, WhatsApp chat transcripts, OAuth tokens, or raw visitor IPs
are stored here. The owner alone grants entitlements AFTER independently verifying
payment. All account IDs must originate from verified Firebase ID tokens.
"""
from __future__ import annotations
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlencode, urlunsplit, parse_qsl
import os
import sqlite3

DATA_DIR = Path(os.environ.get('SPAMSHIELD_DATA_DIR', Path(__file__).resolve().parent/'private_data')).resolve()
DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
DB = DATA_DIR/'commerce.sqlite3'
PLANS = ('normal', 'advanced', 'pro')
RANK = {'normal': 1, 'advanced': 2, 'pro': 3}
# Conservative starting limits; these are NOT prices and can be configured.
DEFAULT_LIMITS = {'normal': 10, 'advanced': 30, 'pro': 60}
EVENTS = {'page_view', 'pricing_view', 'purchase_intent', 'trial_interest', 'login', 'public_scan', 'owned_scan', 'trial_activated', 'paid_activated'}

@contextmanager
def connect():
    cx = sqlite3.connect(str(DB), timeout=20)
    cx.row_factory = sqlite3.Row
    cx.execute('PRAGMA busy_timeout=20000')
    cx.execute('PRAGMA journal_mode=WAL')
    cx.executescript('''
        CREATE TABLE IF NOT EXISTS customers (
            uid TEXT PRIMARY KEY, email TEXT NOT NULL, display_name TEXT NOT NULL,
            created_at TEXT NOT NULL, last_login_at TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS customer_email_idx ON customers(email);
        CREATE TABLE IF NOT EXISTS entitlements (
            uid TEXT PRIMARY KEY REFERENCES customers(uid), plan TEXT NOT NULL,
            kind TEXT NOT NULL, expires_at TEXT NOT NULL,
            activated_at TEXT NOT NULL, verification_note TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS scan_usage (
            day TEXT NOT NULL, uid TEXT NOT NULL, units INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(day,uid));
        CREATE TABLE IF NOT EXISTS counters (
            day TEXT NOT NULL, event TEXT NOT NULL, source TEXT NOT NULL,
            total INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(day,event,source));
        CREATE TABLE IF NOT EXISTS customer_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, uid TEXT NOT NULL,
            event TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS customer_event_uid_idx ON customer_events(uid,created_at);
    ''')
    try:
        yield cx
        cx.commit()
    except Exception:
        cx.rollback()
        raise
    finally:
        cx.close()

def now_utc():
    return datetime.now(timezone.utc)

def register(uid: str, email: str, name: str):
    uid = str(uid).strip()
    email = str(email).strip().casefold()
    if not uid or len(uid) > 160 or '@' not in email or len(email) > 254:
        raise ValueError('Valid verified Firebase user required')
    with connect() as cx:
        now = now_utc().isoformat()
        cx.execute('''INSERT INTO customers(uid,email,display_name,created_at,last_login_at)
                      VALUES(?,?,?,?,?) ON CONFLICT(uid) DO UPDATE SET
                      email=excluded.email,display_name=excluded.display_name,
                      last_login_at=excluded.last_login_at''', (uid,email,str(name)[:120],now,now))

def lookup(identifier: str):
    value = (identifier or '').strip()
    with connect() as cx:
        exact = cx.execute('SELECT * FROM customers WHERE uid=?',(value,)).fetchone()
        if exact: return dict(exact)
        rows = cx.execute('SELECT * FROM customers WHERE email=?',(value.casefold(),)).fetchall()
        if len(rows) != 1: return None
        return dict(rows[0])

def grant(uid: str, plan: str, *, kind: str, days: int, note: str = ''):
    if plan not in PLANS or kind not in ('paid','trial') or not 1 <= days <= 366:
        raise ValueError('Invalid plan, grant type or duration')
    if kind == 'paid' and not note.strip():
        raise ValueError('Record a payment verification reference (do not enter bank/card details)')
    with connect() as cx:
        if not cx.execute('SELECT 1 FROM customers WHERE uid=?',(uid,)).fetchone():
            raise ValueError('The customer must first sign in to SpamShield with Firebase')
        now = now_utc()
        expires = (now + timedelta(days=days)).isoformat()
        cx.execute('''INSERT INTO entitlements(uid,plan,kind,expires_at,activated_at,verification_note)
                      VALUES (?,?,?,?,?,?) ON CONFLICT(uid) DO UPDATE SET
                      plan=excluded.plan,kind=excluded.kind,expires_at=excluded.expires_at,
                      activated_at=excluded.activated_at,verification_note=excluded.verification_note''',
                   (uid,plan,kind,expires,now.isoformat(),note.strip()[:120]))
    return expires

def revoke(uid: str):
    with connect() as cx:
        cx.execute('DELETE FROM entitlements WHERE uid=?',(uid,))

def access(uid: str | None) -> dict:
    result = {'active':False, 'plan':None, 'kind':None, 'expires_at':None,'scans_remaining':0,'daily_limit':0}
    if not uid:return result
    with connect() as cx:
        row = cx.execute('SELECT * FROM entitlements WHERE uid=?',(uid,)).fetchone()
        if not row:return result
        result.update(plan=row['plan'],kind=row['kind'],expires_at=row['expires_at'])
        if datetime.fromisoformat(row['expires_at']) <= now_utc():return result
        limit = max(1, int(os.environ.get('DAILY_SCANS_'+row['plan'].upper(), DEFAULT_LIMITS[row['plan']])))
        used = cx.execute('SELECT units FROM scan_usage WHERE day=? AND uid=?',
                          (now_utc().date().isoformat(),uid)).fetchone()
        result.update(active=True,daily_limit=limit,scans_remaining=max(0,limit-(used[0] if used else 0)))
    return result

def require(uid: str, mode: str | None = None) -> dict:
    a=access(uid)
    if not a['active']: raise PermissionError('No active paid plan or invited trial. Contact us on WhatsApp to request access.')
    if mode and (mode not in RANK or RANK[mode]>RANK[a['plan']]):
        raise PermissionError('This detection level is not included in your plan.')
    return a

def use_scan(uid: str):
    a=require(uid)
    day=now_utc().date().isoformat()
    with connect() as cx:
        cx.execute('BEGIN IMMEDIATE')
        # Refresh access after lock for concurrent requests.
        plan = cx.execute('SELECT plan,expires_at FROM entitlements WHERE uid=?',(uid,)).fetchone()
        if not plan or datetime.fromisoformat(plan['expires_at']) <= now_utc():
            raise PermissionError('Your subscription or trial has expired.')
        limit=max(1,int(os.environ.get('DAILY_SCANS_'+plan['plan'].upper(),DEFAULT_LIMITS[plan['plan']])))
        used=cx.execute('SELECT units FROM scan_usage WHERE day=? AND uid=?',(day,uid)).fetchone()
        if (used[0] if used else 0)>=limit:
            raise PermissionError('Daily scan limit reached for your plan. Please retry tomorrow.')
        cx.execute('INSERT INTO scan_usage(day,uid,units) VALUES (?,?,1) ON CONFLICT(day,uid) DO UPDATE SET units=units+1',(day,uid))

def track(event: str, source: str = '', uid: str | None = None):
    if event not in EVENTS: raise ValueError('Unknown analytics event')
    source = source.strip().casefold()[:40] if source else 'direct'
    source = ''.join(c for c in source if c.isalnum() or c in '_-') or 'direct'
    now=now_utc()
    with connect() as cx:
        cx.execute('''INSERT INTO counters(day,event,source,total) VALUES (?,?,?,1)
                      ON CONFLICT(day,event,source) DO UPDATE SET total=total+1''',
                   (now.date().isoformat(),event,source))
        if uid and event!='page_view':
            cx.execute('INSERT INTO customer_events(uid,event,created_at) VALUES(?,?,?)',(uid,event,now.isoformat()))

def overview():
    with connect() as cx:
        total = cx.execute('SELECT COUNT(*) FROM customers').fetchone()[0]
        entitlements=cx.execute('''SELECT e.plan,e.kind,e.expires_at,c.email,c.uid,c.display_name
                                FROM entitlements e JOIN customers c ON e.uid=c.uid
                                ORDER BY e.activated_at DESC LIMIT 100''').fetchall()
        funnel=cx.execute('''SELECT event,SUM(total) as total FROM counters GROUP BY event ORDER BY event''').fetchall()
        recent=cx.execute('SELECT uid,email,display_name,last_login_at FROM customers ORDER BY last_login_at DESC LIMIT 60').fetchall()
        return {'customers':total,'entitlements':[dict(x) for x in entitlements],
                'events':{r['event']:r['total'] for r in funnel}, 'recent':[dict(x) for x in recent]}

def remove_customer(uid: str):
    with connect() as cx:
        for sql in ('DELETE FROM customers WHERE uid=?','DELETE FROM entitlements WHERE uid=?',
                    'DELETE FROM scan_usage WHERE uid=?','DELETE FROM customer_events WHERE uid=?'):
            cx.execute(sql,(uid,))

def whatsapp_link(base_url: str, plan: str, email: str = '') -> str | None:
    """Only configured official WhatsApp domains; never an arbitrary redirect."""
    if not base_url or plan not in (*PLANS,'trial'): return None
    parsed=urlsplit(base_url.strip())
    if (parsed.scheme!='https' or parsed.hostname not in ('wa.me','api.whatsapp.com')
        or parsed.username or parsed.password or parsed.fragment):
        return None
    msg = 'Hello, I am interested in SpamShield '+ ('an invited trial' if plan == 'trial' else plan.title()+' plan')+'.'
    if email: msg += ' My registered account email is '+email[:254]+'.'
    msg += ' Please send payment details or next steps.'
    query=dict(parse_qsl(parsed.query,keep_blank_values=True));query['text']=msg
    return urlunsplit((parsed.scheme,parsed.netloc,parsed.path,urlencode(query),'') )


def purge():
    """Keep short-lived activity data, not indefinite click/scan history."""
    with connect() as cx:
        now=now_utc()
        cx.execute('DELETE FROM scan_usage WHERE day<?',((now-timedelta(days=31)).date().isoformat(),))
        cx.execute('DELETE FROM counters WHERE day<?',((now-timedelta(days=90)).date().isoformat(),))
        cx.execute('DELETE FROM customer_events WHERE created_at<?',((now-timedelta(days=90)).isoformat(),))
