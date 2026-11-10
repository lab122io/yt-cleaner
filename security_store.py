"""SQLite-backed rate/quota counters, channel allowlists and local audit metadata.
Never log or store API tokens here. Token encryption is performed separately.
"""
from __future__ import annotations
from datetime import datetime, timezone, timedelta
from pathlib import Path
import os
from contextlib import contextmanager
import sqlite3
import time

ROOT = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get('SPAMSHIELD_DATA_DIR',str(ROOT/'private_data'))).resolve()
DATA_DIR.mkdir(mode=0o700,parents=True,exist_ok=True)
DB = DATA_DIR / 'security.sqlite3'

@contextmanager
def connect():
    cx = sqlite3.connect(str(DB), timeout=15)
    cx.row_factory = sqlite3.Row
    cx.execute('PRAGMA busy_timeout=15000')
    cx.execute('PRAGMA journal_mode=WAL')
    cx.executescript('''
    CREATE TABLE IF NOT EXISTS quota(day TEXT PRIMARY KEY, units INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS account_quota(day TEXT NOT NULL, account_id TEXT NOT NULL,
        units INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(day,account_id));
    CREATE TABLE IF NOT EXISTS rate_events(scope TEXT NOT NULL, identifier TEXT NOT NULL,
        at_time INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS rate_idx ON rate_events(scope, identifier, at_time);
    CREATE TABLE IF NOT EXISTS allowlist(account_id TEXT NOT NULL, channel_id TEXT NOT NULL,
        author_id TEXT NOT NULL, PRIMARY KEY(account_id,channel_id,author_id));
    CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY, account_id TEXT NOT NULL,
        event TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', at_time TEXT NOT NULL);
    ''')
    try:
        yield cx
        cx.commit()
    except Exception:
        cx.rollback()
        raise
    finally:
        cx.close()

def quota_take(account_id:str, units:int, *, limit:int, per_account:int):
    if units<1 or units>50:
        raise ValueError('Invalid API quota reservation')
    day=datetime.now(timezone.utc).strftime('%Y-%m-%d')
    with connect() as cx:
        cx.execute('BEGIN IMMEDIATE')
        used=cx.execute('SELECT units FROM quota WHERE day=?',(day,)).fetchone()
        user=cx.execute('SELECT units FROM account_quota WHERE day=? AND account_id=?',
                        (day,account_id)).fetchone()
        if (used and used[0] or 0)+units>limit or (user and user[0] or 0)+units>per_account:
            raise ValueError('SpamShield daily quota budget reached. Try tomorrow.')
        cx.execute('INSERT INTO quota(day,units) VALUES(?,?) ON CONFLICT(day) DO UPDATE SET units=units+excluded.units',(day,units))
        cx.execute('''INSERT INTO account_quota(day,account_id,units) VALUES(?,?,?)
            ON CONFLICT(day,account_id) DO UPDATE SET units=units+excluded.units''',(day,account_id,units))

def rate_allow(scope:str,identifier:str,*,maximum:int,period:int):
    now=int(time.time())
    with connect() as cx:
        cx.execute('BEGIN IMMEDIATE')
        cx.execute('DELETE FROM rate_events WHERE at_time<?',(now-period*2,))
        count=cx.execute('SELECT COUNT(*) FROM rate_events WHERE scope=? AND identifier=? AND at_time>=?',
                         (scope,identifier,now-period)).fetchone()[0]
        if count>=maximum: return False
        cx.execute('INSERT INTO rate_events(scope,identifier,at_time) VALUES(?,?,?)',(scope,identifier,now))
        return True

def list_allow(account:str, channel:str)->set[str]:
    with connect() as cx:
        return {r[0] for r in cx.execute('SELECT author_id FROM allowlist WHERE account_id=? AND channel_id=?',
                                         (account,channel))}

def update_allow(account:str, channel:str, author_id:str, *, add:bool):
    with connect() as cx:
        if add:
            cx.execute('INSERT OR IGNORE INTO allowlist VALUES (?,?,?)',(account,channel,author_id))
        else:
            cx.execute('DELETE FROM allowlist WHERE account_id=? AND channel_id=? AND author_id=?',
                       (account,channel,author_id))

def audit(account:str,event:str,detail:str=''):
    with connect() as cx:
        cx.execute('INSERT INTO audit_log(account_id,event,detail,at_time) VALUES(?,?,?,?)',
                   (account,event,detail[:160],datetime.now(timezone.utc).isoformat()))

def delete_account(account:str, channel:str|None=None):
    with connect() as cx:
        if channel:
            cx.execute('DELETE FROM allowlist WHERE account_id=? AND channel_id=?',(account,channel))
        else:
            cx.execute('DELETE FROM allowlist WHERE account_id=?',(account,))
            cx.execute('DELETE FROM audit_log WHERE account_id=?',(account,))
            cx.execute('DELETE FROM account_quota WHERE account_id=?',(account,))

def purge():
    cutoff=(datetime.now(timezone.utc)-timedelta(days=28)).isoformat()
    day=(datetime.now(timezone.utc)-timedelta(days=28)).strftime('%Y-%m-%d')
    with connect() as cx:
        cx.execute('DELETE FROM audit_log WHERE at_time<?',(cutoff,))
        cx.execute('DELETE FROM quota WHERE day<?',(day,))
        cx.execute('DELETE FROM account_quota WHERE day<?',(day,))
        cx.execute('DELETE FROM rate_events WHERE at_time<?',(int(time.time())-3600,))
