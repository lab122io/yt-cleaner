"""SpamShield private-beta Flask interface to ThioJoe's upstream filter routines.

Web OAuth (not desktop token.pickle), encrypted session token, review-only batches,
per-user queue state, and isolated filter subprocess. Not audited for unrestricted
public use; external Google verification, API compliance and real-channel tests
remain release gates.
"""
from __future__ import annotations

import os
import json
from pathlib import Path
import secrets
import logging
import re
import time
from datetime import timedelta
from urllib.parse import urlsplit
from cryptography.fernet import Fernet, InvalidToken
from cachelib.file import FileSystemCache


import requests
from dotenv import load_dotenv
from flask import Flask, abort, flash, redirect, render_template, request, session, url_for, send_file, jsonify
from flask_session import Session
from google_auth_oauthlib.flow import Flow

from thiojoe_engine import EngineError, evaluate_comments, source_folder
from extra_filters import RuleConfigError
from filter_profiles import PROFILE_NAMES, profile_settings
from trusted_creators import remove_existing
from youtube_utils import parse_video_id, normalize_comment

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")
import security_store
import channel_queue as queue
import commerce
import firebase_login
# ONE application process, served on BOTH localhost and your public domain.
# APP_BASE_URL is the permanent public URL; localhost is a second access URL.
# Do not create multiple Flask applications or switch modes when tunnelling.
APP_BASE_URL = os.getenv('APP_BASE_URL', 'https://spamytchecker.dpdns.org').strip().rstrip('/')
LOCAL_BASE_URL = 'http://localhost:5000'
_public_url = urlsplit(APP_BASE_URL)
if (_public_url.scheme != 'https' or not _public_url.hostname or
        _public_url.username or _public_url.password or _public_url.path or
        _public_url.query or _public_url.fragment or _public_url.port):
    raise RuntimeError('APP_BASE_URL must be a public HTTPS origin, e.g. https://spamytchecker.dpdns.org')
PUBLIC_HOST = _public_url.hostname.lower()
# OAuthlib rejects HTTP callback URIs. This combined local/public development
# server uses HTTP ONLY for the fixed localhost:5000 callback; every real-domain
# redirect URI is unconditionally HTTPS, fixed from APP_BASE_URL, and validated
# by Google's Web OAuth client. This oauthlib exception is process-global, so do
# NOT permit other origins or HTTP hosts and keep the server bound to loopback.
os.environ['OAUTHLIB_INSECURE_TRANSPORT'] = '1'
PUBLIC_YOUTUBE_API_KEY = os.getenv('YOUTUBE_PUBLIC_API_KEY', '').strip()
WHATSAPP_CHAT_URL = os.getenv('WHATSAPP_CHAT_URL', '').strip()
ADMIN_FIREBASE_UID = os.getenv('ADMIN_FIREBASE_UID', '').strip()
BETA_ALLOWED_EMAILS = {x.strip().casefold() for x in os.getenv('BETA_ALLOWED_EMAILS', '').split(',') if x.strip()}

# Production secrets and data isolation apply even when opened via localhost:
# localhost and the public domain run the SAME process and share a database.
if len(os.getenv('FLASK_SECRET_KEY', '')) < 48:
    raise RuntimeError('Set a stable FLASK_SECRET_KEY of at least 48 characters in .env')
if not os.getenv('TOKEN_ENCRYPTION_KEY'):
    raise RuntimeError('Set a stable TOKEN_ENCRYPTION_KEY (a Fernet key) in .env')
if not os.getenv('SUPPORT_EMAIL'):
    raise RuntimeError('Set SUPPORT_EMAIL for the public privacy/contact pages')
if not os.getenv('SPAMSHIELD_DATA_DIR'):
    raise RuntimeError('Set SPAMSHIELD_DATA_DIR to a private persistent folder OUTSIDE the source tree')
data_root = Path(os.environ['SPAMSHIELD_DATA_DIR']).expanduser().resolve()
if data_root == ROOT or ROOT in data_root.parents:
    raise RuntimeError('SPAMSHIELD_DATA_DIR must be outside the project/source tree')

# Google accepts HTTP redirect URIs for localhost, and HTTPS for public URLs.
# Set both pairs in the SAME Google OAuth Web application credentials.
def public_request() -> bool:
    return (urlsplit('//' + request.host).hostname or '').casefold() == PUBLIC_HOST

def active_origin() -> str:
    return APP_BASE_URL if public_request() else LOCAL_BASE_URL

def enforce_beta(email: str) -> None:
    # Optional allowlist. An empty list does not bypass Google's OAuth testing
    # limits or verification requirements for unapproved public users.
    if BETA_ALLOWED_EMAILS and email.casefold() not in BETA_ALLOWED_EMAILS:
        raise PermissionError('Access is limited to invited accounts.')

DATA_DIR = security_store.DATA_DIR
MAX_COMMENTS = max(50,min(int(os.getenv('MAX_COMMENTS_PER_VIDEO','200')),500))
SHARED_BUDGET = max(100,int(os.getenv('DAILY_API_BUDGET','7500')))
USER_BUDGET = max(50,int(os.getenv('PER_ACCOUNT_API_BUDGET','800')))
if SHARED_BUDGET > 10000:
    raise RuntimeError('DAILY_API_BUDGET must not exceed 10000 without a quota increase')
FERNET_KEY = os.environ['TOKEN_ENCRYPTION_KEY'].encode('ascii')
try:
    TOKEN_CIPHER=Fernet(FERNET_KEY)
except (ValueError,TypeError) as exc:
    raise RuntimeError('TOKEN_ENCRYPTION_KEY must be a valid Fernet key') from exc

def store_auth(data:dict):
    session['youtube_auth_cipher'] = TOKEN_CIPHER.encrypt(json.dumps(data).encode()).decode()

def load_auth()->dict:
    encrypted=session.get('youtube_auth_cipher','')
    if not encrypted: raise ValueError('Connect your YouTube channel first')
    try:
        return json.loads(TOKEN_CIPHER.decrypt(encrypted.encode()).decode())
    except (InvalidToken,ValueError) as exc:
        raise ValueError('Session authorization expired; connect again.') from exc

def connected():
    return bool(session.get('youtube_auth_cipher') and session.get('channel') and session.get('account'))

CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "").strip()
CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
HAS_GOOGLE = bool(CLIENT_ID and CLIENT_SECRET and "REPLACE" not in CLIENT_ID + CLIENT_SECRET)
ORIGINAL = os.getenv("THIOJOE_PATH", "").strip().strip('"').strip("'")
GOOGLE_AUTH = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN = "https://oauth2.googleapis.com/token"
YOUTUBE_API = "https://www.googleapis.com/youtube/v3"
YOUTUBE_SCOPE = "https://www.googleapis.com/auth/youtube.force-ssl"
# Google returns canonical OAuth2 userinfo scope URIs in its token response.
# Request the SAME canonical values, otherwise oauthlib raises:
# Warning: Scope has changed from "email openid profile" to
# "https://www.googleapis.com/auth/userinfo.email openid
# https://www.googleapis.com/auth/userinfo.profile".
# Keep strict scope validation enabled; do not set OAUTHLIB_RELAX_TOKEN_SCOPE.
# Website identity now uses Firebase Authentication, not this Google OAuth client.
# Google OAuth is retained exclusively for YouTube management consent.


def scan_counts(rows: list[dict]) -> dict:
    """Differentiate fetched comments from those eligible for moderation filters.

    ThioJoe deliberately skips channel-owner authors and whitelisted authors.
    Our local adapter explicitly skips owner and author-ID-missing comments.
    The whitelist is handled inside the original function, and is not counted
    here as an excluded author because that reason is not surfaced by upstream.
    """
    owner = sum(row.get("reason") == "Channel owner" for row in rows)
    unknown = sum(row.get("reason") == "Author ID unavailable — skipped" for row in rows)
    return {
        "fetched": len(rows),
        "owner_excluded": owner,
        "unknown_excluded": unknown,
        "eligible": len(rows) - owner - unknown,
        "matched": sum(bool(row.get("flagged")) for row in rows),
    }


app = Flask(__name__)
SESSION_DIR=DATA_DIR/'sessions'
SESSION_DIR.mkdir(mode=0o700,parents=True,exist_ok=True)
app.config.update(
    SECRET_KEY=os.environ['FLASK_SECRET_KEY'],
    SESSION_TYPE='cachelib',
    SESSION_CACHELIB=FileSystemCache(cache_dir=str(SESSION_DIR),threshold=2000),
    SESSION_PERMANENT=True,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    SESSION_COOKIE_NAME='__Host-spamshield',  # overridden per request below
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=True,  # overridden per request below
    SESSION_COOKIE_PATH='/',
    MAX_CONTENT_LENGTH=32_768,
    TRUSTED_HOSTS=[PUBLIC_HOST, "localhost", "127.0.0.1"],
)
Session(app)
# Flask-Session calls these interface methods when opening and saving a session.
# Per-request methods avoid mutating global app.config in concurrent requests.
# Public HTTPS gets __Host- and Secure; localhost HTTP gets a separate cookie.
# Host is checked via Flask TRUSTED_HOSTS before cookie handling.
app.session_interface.get_cookie_name = lambda app: (
    '__Host-spamshield' if public_request() else 'spamshield_local')
app.session_interface.get_cookie_secure = lambda app: public_request()
# SPAMSHIELD_HOST_AWARE_SESSION_FIX_V1
# Flask-Session 0.8 open_session reads the static config cookie name instead of
# calling get_cookie_name(). Use a matching cookie name on both read and write.
# Distinct host-only cookies are kept for local HTTP vs public HTTPS requests.
from types import MethodType as _SpamShieldMethodType
from itsdangerous import BadSignature as _SpamShieldBadSignature

def _spamshield_host_aware_open_session(self, flask_app, incoming_request):
    incoming_host = (urlsplit('//' + incoming_request.host).hostname or '').casefold()
    cookie_name = '__Host-spamshield' if incoming_host == PUBLIC_HOST else 'spamshield_local'
    session_id = incoming_request.cookies.get(cookie_name)
    if not session_id:
        session_id = self._generate_sid(self.sid_length)
        return self.session_class(sid=session_id, permanent=self.permanent)
    if self.use_signer:
        try:
            session_id = self._unsign(flask_app, session_id)
        except _SpamShieldBadSignature:
            session_id = self._generate_sid(self.sid_length)
            return self.session_class(sid=session_id, permanent=self.permanent)
    saved_data = self._retrieve_session_data(self._get_store_id(session_id))
    if saved_data is not None:
        return self.session_class(saved_data, sid=session_id)
    session_id = self._generate_sid(self.sid_length)
    return self.session_class(sid=session_id, permanent=self.permanent)

app.session_interface.open_session = _SpamShieldMethodType(
    _spamshield_host_aware_open_session, app.session_interface
)
# END_SPAMSHIELD_HOST_AWARE_SESSION_FIX_V1


LAST_PURGE=0.0
@app.before_request
def inbound_guard():
    # 127.0.0.1 and localhost have different cookies. Canonicalize the local
    # hostname BEFORE any login/state is stored; keep the public host separate.
    if request.host.split(':', 1)[0].casefold() == '127.0.0.1':
        if request.method in ('GET', 'HEAD'):
            return redirect(LOCAL_BASE_URL + request.full_path.rstrip('?'), code=302)
        abort(400, 'Use ' + LOCAL_BASE_URL + ' for local form submissions')

    # Previous Google-login sessions cannot be mistaken for Firebase identities.
    if session.get('account') and session.get('firebase_uid') != session['account'].get('id'):
        session.clear()
    # All privileged customer and admin requests require verified Firebase login.
    protected_paths = {'/scan','/hold','/auth/youtube','/auth/youtube/callback',
       '/channel/start','/channel/scan-next','/channel/process-one','/channel/resume',
       '/channel/recover','/channel/reviewed','/channel/hold','/channel/reset','/allowlist'}
    if request.path in protected_paths or request.path.startswith('/admin'):
        if not session.get('account') or not session.get('firebase_uid'):
            abort(401, 'Sign in to your SpamShield Firebase account first.')
    if request.path in protected_paths and request.path not in ('/scan',):
        try: commerce.require(session['account']['id'])
        except PermissionError as exc: abort(403, str(exc))
    # Defense in depth. Also schedule tools/housekeeping.py daily independent of traffic.
    global LAST_PURGE
    if time.monotonic()-LAST_PURGE>12*3600:
        security_store.purge()
        commerce.purge()
        with queue.connect() as cx:
            queue.purge_old(cx,days=28)
        LAST_PURGE=time.monotonic()
    # Build callbacks from a validated host and fixed known origins; never trust X-Forwarded-Host.
    if request.path in ('/auth/login','/auth/youtube','/auth/firebase/session'):
        # Public visitors arrive over one Cloudflare tunnel/IP. Do not rate-limit
        # all of them together as if they were one account.
        identity=session.get('firebase_uid') or csrf_token()
        if not security_store.rate_allow('oauth',identity,maximum=20,period=3600):
            abort(429,'Too many login or authorization attempts')
    if request.method == 'POST' and session.get('account') and request.path in (
        '/scan','/channel/start','/channel/scan-next'):
        user_id=session['account']['id']
        if not security_store.rate_allow('scan',user_id,maximum=24,period=3600):
            abort(429,'Scan request rate limit reached; retry later')

def engine_state():
    if not ORIGINAL:
        return False, "Set THIOJOE_PATH in .env to the existing original application folder."
    try:
        source_folder(ORIGINAL)
        return True, "Original ThioJoe source detected"
    except EngineError as err:
        return False, str(err)


def csrf_token() -> str:
    if not session.get("csrf"):
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


@app.context_processor
def template_context():
    return {"csrf_token": csrf_token, "has_google": HAS_GOOGLE,
            "firebase_ready": firebase_login.configured(), "engine_state": engine_state()}


def check_csrf():
    expected = session.get("csrf")
    supplied = request.form.get("csrf")
    if not expected or not supplied or not secrets.compare_digest(expected, supplied):
        abort(400, "Invalid form token. Reload the page and retry.")


def flow_for(
    scopes: list[str], callback: str, state: str | None = None,
    code_verifier: str | None = None,
) -> Flow:
    """Build a Google web OAuth flow, restoring PKCE verifier on callback.

    google-auth-oauthlib adds a PKCE code_challenge during authorization.
    The SAME verifier must be supplied during code exchange, even though
    OAuth redirects create a fresh Python Flow instance.
    """
    if not HAS_GOOGLE:
        raise RuntimeError("Google OAuth is not configured")
    flow = Flow.from_client_config({"web": {
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "auth_uri": GOOGLE_AUTH,
        "token_uri": GOOGLE_TOKEN,
        "redirect_uris": [active_origin() + callback],
    }}, scopes=scopes, state=state, code_verifier=code_verifier)
    flow.redirect_uri = active_origin() + callback
    return flow


def get_youtube(path: str, *, params: dict) -> dict:
    auth = load_auth()
    def call(token: str):
        return requests.get(YOUTUBE_API + path, params=params,
                            headers={"Authorization": f"Bearer {token}"}, timeout=25)
    security_store.quota_take(session["account"]["id"],1,limit=SHARED_BUDGET,per_account=USER_BUDGET)
    response = call(auth["access_token"])
    if response.status_code == 401 and auth.get("refresh_token"):
        token_response = requests.post(GOOGLE_TOKEN, data={
            "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET,
            "refresh_token": auth["refresh_token"], "grant_type": "refresh_token",
        }, timeout=25)
        token_response.raise_for_status()
        auth["access_token"] = token_response.json()["access_token"]
        store_auth(auth)
        security_store.quota_take(session["account"]["id"],1,limit=SHARED_BUDGET,per_account=USER_BUDGET)
        response = call(auth["access_token"])
    response.raise_for_status()
    return response.json()



def get_public_youtube(path: str, *, params: dict) -> dict:
    """Read published YouTube data using server-side API key; never permits writes."""
    if not PUBLIC_YOUTUBE_API_KEY or 'REPLACE' in PUBLIC_YOUTUBE_API_KEY:
        raise ValueError('Public-video scanning is not configured. Set YOUTUBE_PUBLIC_API_KEY privately.')
    if path not in ('/videos','/commentThreads','/comments'):
        raise ValueError('Public API key cannot call this endpoint')
    account = session.get('account')
    if not account or session.get('firebase_uid') != account.get('id'):
        raise PermissionError('SpamShield login required')
    security_store.quota_take(account['id'],1,limit=SHARED_BUDGET,per_account=USER_BUDGET)
    arguments = {**params, 'key': PUBLIC_YOUTUBE_API_KEY}
    try:
        result = requests.get(YOUTUBE_API+path,params=arguments,timeout=25)
        result.raise_for_status()
        return result.json()
    except requests.RequestException as exc:
        # requests.HTTPError contains the full request URL (including the API key).
        # Do not display or log that URL in a public Flask response.
        status = getattr(getattr(exc, 'response', None), 'status_code', 'network')
        raise ValueError(f'Public YouTube API request failed (status {status}). Check key, quota or video availability.') from None


def hold_comments(ids: list[str]) -> None:
    auth = load_auth()
    security_store.quota_take(session["account"]["id"],50,limit=SHARED_BUDGET,per_account=USER_BUDGET)
    response = requests.post(YOUTUBE_API + "/comments/setModerationStatus",
            params={"id": ",".join(ids), "moderationStatus": "heldForReview"},
            headers={"Authorization": f"Bearer {auth['access_token']}"}, timeout=25)
    # No automatic retries for write operations.
    response.raise_for_status()


def fetch_video_comments(video_id: str, reader=None) -> list[dict]:
    reader = reader or get_youtube
    deadline=time.monotonic()+35
    comments: list[dict] = []
    page_token = None
    while len(comments) < MAX_COMMENTS:
        if time.monotonic()>deadline: raise ValueError('Video fetch exceeded 35 seconds; reduce comment cap or retry.')
        params = {"part": "snippet", "videoId": video_id, "maxResults": min(100, MAX_COMMENTS - len(comments)),
                  "textFormat": "plainText", "order": "time"}
        if page_token:
            params["pageToken"] = page_token
        page = reader("/commentThreads", params=params)
        for thread in page.get("items", []):
            top = thread["snippet"]["topLevelComment"]
            comments.append(normalize_comment(top, video_id=video_id))
            if len(comments) >= MAX_COMMENTS:
                break
            total_replies = thread["snippet"].get("totalReplyCount", 0)
            if not total_replies:
                continue
            # Use comments.list for complete replies; commentThreads embeds only some.
            reply_token = None
            while len(comments) < MAX_COMMENTS:
                if time.monotonic()>deadline: raise ValueError('Video fetch exceeded 35 seconds; reduce comment cap or retry.')
                rp = {"part": "snippet", "parentId": top["id"],
                      "maxResults": min(100, MAX_COMMENTS - len(comments)), "textFormat": "plainText"}
                if reply_token:
                    rp["pageToken"] = reply_token
                replies = reader("/comments", params=rp)
                for reply in replies.get("items", []):
                    comments.append(normalize_comment(reply, video_id=video_id,
                        parent_author_id=(top["snippet"].get("authorChannelId") or {}).get("value")))
                reply_token = replies.get("nextPageToken")
                if not reply_token or not replies.get("items"):
                    break
        page_token = page.get("nextPageToken")
        if not page_token or not page.get("items"):
            break
    return comments[:MAX_COMMENTS]


def apply_channel_allowlist(rows,allowed:set[str]):
    for row in rows:
        if row.get('author_id') in allowed:
            row['flagged']=False
            row['reason']='Trusted author — excluded'
            row['rule_matches']=[]
    return rows

@app.get("/")
def index():
    # Aggregate page count only; no IP address, cookie ID or fingerprint saved.
    if not request.headers.get('Purpose') == 'prefetch':
        commerce.track('page_view', request.args.get('utm_source',''))
    results = session.get("results", [])
    queue_status = None
    if session.get("account") and session.get("channel"):
        with queue.connect() as cx:
            job = queue.current_job(cx, session["account"]["id"], session["channel"]["id"])
            queue_status = queue.status(cx, job)
    trusted=security_store.list_allow(session['account']['id'],session['channel']['id']) \
        if session.get('account') and session.get('channel') else set()
    scan_pause=session.get('scan_paused_error')
    return render_template("index.html", scan_pause=scan_pause,max_comments=MAX_COMMENTS, release_mode=('public' if public_request() else 'local'), trusted_authors=sorted(trusted), account=session.get("account"),
        channel=session.get("channel"), results=results,
        flagged_count=sum(bool(r.get("flagged")) for r in results),
        scan_info=session.get("scan_info"), demo=session.get("demo", False),
        selected_options=session.get("selected_options", {}), selected_search=session.get("selected_search", ""),
        queue_status=queue_status, membership=commerce.access(session.get('firebase_uid')),
        whatsapp_enabled=bool(commerce.whatsapp_link(WHATSAPP_CHAT_URL,'normal')),
        public_api_enabled=bool(PUBLIC_YOUTUBE_API_KEY and 'REPLACE' not in PUBLIC_YOUTUBE_API_KEY),
        is_admin=bool(ADMIN_FIREBASE_UID and session.get('firebase_uid')==ADMIN_FIREBASE_UID))


@app.get("/auth/login")
def login():
    if not firebase_login.configured():
        flash('Set up Firebase Authentication before signing in.', 'error')
        return redirect(url_for('index') + '#workspace')
    return render_template('firebase_signin.html', firebase_config=firebase_login.client_config())

@app.post('/auth/firebase/session')
def firebase_session():
    check_csrf()
    token=(request.form.get('id_token') or '').strip()
    try:
        identity=firebase_login.verify_customer_token(token)
        enforce_beta(identity['email'])
        # No Google OAuth management token is imported when creating website login.
        # Rotate the server-side session ID before clearing authenticated state.
        # Flask-Session regenerate() is a no-op on an empty session.
        app.session_interface.regenerate(session)
        session.clear()
        session['account']=identity
        session['firebase_uid']=identity['id']
        commerce.register(identity['id'],identity['email'],identity['name'])
        commerce.track('login', uid=identity['id'])
        security_store.audit(identity['id'],'firebase_login')
        return jsonify({'ok':True, 'next':url_for('index')+'#workspace'})
    except (ValueError, RuntimeError, PermissionError) as exc:
        return jsonify({'ok':False,'error':str(exc)}),403
    except Exception:
        app.logger.exception('Firebase server login failed')
        return jsonify({'ok':False,'error':'Firebase verification failed; check server credentials.'}),503

@app.get('/auth/login/callback')
def retired_login_callback():
    abort(410, 'Website login now uses Firebase. Start again from /auth/login.')

@app.get("/auth/youtube")
def connect_channel():
    if not session.get("account"):
        return redirect(url_for("login"))
    flow = flow_for([YOUTUBE_SCOPE], "/auth/youtube/callback")
    link, state = flow.authorization_url(access_type="offline", prompt="consent select_account",
                                         include_granted_scopes="false")
    session["oauth_youtube_state"] = state
    session["oauth_youtube_verifier"] = flow.code_verifier  # server-side session
    return redirect(link)


@app.get("/auth/youtube/callback")
def youtube_callback():
    if not session.get("account"):
        abort(403)
    saved = session.pop("oauth_youtube_state", "")
    verifier = session.pop("oauth_youtube_verifier", None)
    if not saved or request.args.get("state") != saved:
        abort(400, 'YouTube authorization state mismatch. Restart Connect YouTube from ' + active_origin() + ' in the same browser session.')
    if request.args.get("error"):
        flash("YouTube connection was cancelled.", "error")
        return redirect(url_for("index"))
    if not verifier:
        abort(400, "YouTube authorization expired or PKCE verifier missing. Connect again.")
    flow = flow_for([YOUTUBE_SCOPE], "/auth/youtube/callback", saved, verifier)
    flow.fetch_token(authorization_response=active_origin() + request.full_path.rstrip('?'))
    if YOUTUBE_SCOPE not in set(flow.credentials.scopes or []):
        abort(403, "YouTube permission not granted")
    app.session_interface.regenerate(session)
    store_auth({"access_token":flow.credentials.token,
                "refresh_token":flow.credentials.refresh_token})
    try:
        data = get_youtube("/channels", params={"part": "snippet", "mine": "true", "maxResults": 1})
        channel = (data.get("items") or [None])[0]
        if not channel:
            raise ValueError("This Google account has no accessible YouTube channel")
        session["channel"] = {"id": channel["id"], "title": channel["snippet"]["title"]}
        session.pop("results", None)
        security_store.audit(session["account"]["id"],"youtube_connected")
        flash("YouTube channel connected successfully.", "success")
    except (requests.RequestException, KeyError, ValueError) as exc:
        session.pop("youtube_auth_cipher", None)
        flash(f"YouTube connection failed: {exc}", "error")
    return redirect(url_for("index"))


@app.post("/scan")
def scan():
    check_csrf()
    if not session.get('account'):
        abort(401, 'Sign in using Firebase first.')
    video_id=parse_video_id(request.form.get('video',''))
    if not video_id:
        flash('Enter a valid public YouTube video URL or 11-character ID.','error')
        return redirect(url_for('index')+'#scan')
    try:
        mode,search,options=profile_settings(request.form)
        commerce.require(session['account']['id'], options['profile'])
        if mode!='RepeatOnly':
            ready,msg=engine_state()
            if not ready:raise EngineError(msg)
        reader = get_public_youtube if PUBLIC_YOUTUBE_API_KEY else get_youtube
        if reader is get_youtube and not connected():
            raise ValueError('Public scans require a server-side YOUTUBE_PUBLIC_API_KEY; YouTube connection is not required once it is configured.')
        meta=reader('/videos',params={'part':'snippet','id':video_id})
        items=meta.get('items',[])
        if not items: raise ValueError('Public video not found, deleted or inaccessible')
        info=items[0]['snippet']
        owner_id=info.get('channelId','')
        owner_name=info.get('channelTitle','Channel')
        can_moderate=bool(connected() and owner_id==session['channel']['id'])
        if reader is get_youtube and not can_moderate:
            raise ValueError('For videos outside your connected channel, configure the public API key')
        # Reserve one of the subscriber's daily scan credits, even if API fails.
        commerce.use_scan(session['account']['id'])
        comments=fetch_video_comments(video_id, reader=reader)
        matches=evaluate_comments(ORIGINAL,comments,owner_id=owner_id,
                  owner_name=owner_name,mode=mode,search=search,extra_options=options)
        if can_moderate:
            apply_channel_allowlist(matches,security_store.list_allow(session['account']['id'],owner_id))
        session['selected_options']=options
        session['selected_search']=search if mode=='Text' else ''
        session['results']=matches
        session['scan_moderatable']=can_moderate
        session['scan_info']={'video_id':video_id,'title':info.get('title',''), 'mode':mode,
            'count':len(matches),'limited':len(matches)==MAX_COMMENTS,
            'counts':scan_counts(matches),'extra_options':options}
        session['demo']=False
        commerce.track('owned_scan' if can_moderate else 'public_scan',uid=session['account']['id'])
        flash(f"Fetched {len(matches)} published comments; {sum(bool(r.get('flagged')) for r in matches)} flagged. " +
              ('Manual moderation is available for your connected channel.' if can_moderate else
               'READ-ONLY: this video is not your authorized channel. No moderation permitted.'), 'success')
        return redirect(url_for('index')+'#results')
    except PermissionError as exc:
        flash(str(exc),'error')
    except (EngineError,RuleConfigError,requests.RequestException,KeyError,ValueError) as exc:
        flash(f'Scan failed: {exc}','error')
    return redirect(url_for('index')+'#scan')


DEMO_COMMENTS = [
    {"id": "demo-1", "author": "Official Winner — Telegram", "author_id": "UCspam1", "text": "You won a prize! Message me on Telegram for payment.", "video_id": "demo-v", "published_at": "2026-01-01T10:00:00Z", "parent_author_id": None, "is_reply": False},
    {"id": "demo-2", "author": "Helpful Viewer", "author_id": "UCviewer2", "text": "Great tutorial, thank you!", "video_id": "demo-v", "published_at": "2026-01-01T11:00:00Z", "parent_author_id": None, "is_reply": False},
    {"id": "demo-3", "author": "Investment Signal", "author_id": "UCspam3", "text": "Earn guaranteed money, whatsapp number in bio", "video_id": "demo-v", "published_at": "2026-01-01T12:00:00Z", "parent_author_id": None, "is_reply": False},
    {"id": "demo-4", "author": "Viewer Sample", "author_id": "UCviewer4", "text": "Check bio", "video_id": "demo-v", "published_at": "2026-01-01T13:00:00Z", "parent_author_id": None, "is_reply": False},
    {"id": "demo-5", "author": "Viewer Sample", "author_id": "UCviewer4", "text": "Check bio", "video_id": "demo-v", "published_at": "2026-01-01T14:00:00Z", "parent_author_id": None, "is_reply": False},
]


@app.post("/demo")
def demo():
    check_csrf()
    if not session.get('account'): abort(401,'Firebase sign-in required')
    try: commerce.require(session['account']['id'], 'pro')
    except PermissionError as exc: abort(403,str(exc))
    try:
        mode, search = request.form.get("mode", "AutoSmart"), request.form.get("search", "")
        options = {"special_lists": True, "normal_rules": False, "general_rules": True,
                   "keywords": [], "usernames": [], "author_ids": []}
        matches = evaluate_comments(ORIGINAL, DEMO_COMMENTS, owner_id="UCdemoowner",
                      owner_name="My Test Channel", mode=mode, search=search, extra_options=options)
        # Local offline demo must also work BEFORE Google login/channel connection.
        # If a creator is connected, honor their trusted-author allowlist.
        if session.get('account') and session.get('channel'):
            allowed_authors=security_store.list_allow(session['account']['id'],session['channel']['id'])
            apply_channel_allowlist(matches,allowed_authors)
        session["selected_options"] = options
        session["results"] = matches
        session["scan_info"] = {"video_id": "demo", "title": "Offline demo (original ThioJoe filtering engine)",
                                "mode": mode, "count": len(matches), "limited": False,
                                "counts": scan_counts(matches)}
        session["demo"] = True
        flash("Demo comments analyzed with the original ThioJoe engine plus Special and General extras. No Google account needed; no moderation performed.", "success")
    except EngineError as exc:
        flash(f"Demo unavailable: {exc}", "error")
    return redirect(url_for("index"))


@app.post("/self-test")
def engine_self_test():
    """Deterministic offline *Text* integration test; never touches YouTube.

    This only demonstrates that the real original engine can match a string
    on a synthetic non-owner comment. It is not an Auto-Smart accuracy test.
    """
    check_csrf()
    if session.get('firebase_uid') != ADMIN_FIREBASE_UID or not ADMIN_FIREBASE_UID:
        abort(403, 'Offline engine diagnostics are available to the operator only')
    try:
        matches = evaluate_comments(
            ORIGINAL, DEMO_COMMENTS, owner_id="UCdemoowner",
            owner_name="My Test Channel", mode="Text", search="telegram"
        )
        counts = scan_counts(matches)
        session["results"] = matches
        session["scan_info"] = {
            "video_id": "demo", "title": "Offline original-engine integration self-test",
            "mode": "Text (telegram)", "count": len(matches), "limited": False,
            "counts": counts,
        }
        session["demo"] = True
        if not matches or not matches[0].get("flagged"):
            flash("SELF-TEST FAILED: the original Text filter did not match the known "
                  "synthetic Telegram example. Check your source/adapter configuration. "
                  "No YouTube comments were accessed or changed.", "error")
        else:
            flash(f"SELF-TEST PASSED: the original Text filter matched "
                  f"{counts['matched']} of {counts['eligible']} eligible demo comments. "
                  "This verifies basic integration, not Auto-Smart accuracy. "
                  "No YouTube comments were accessed or changed.", "success")
    except EngineError as exc:
        flash(f"Offline engine self-test failed: {exc}", "error")
    return redirect(url_for("index"))


@app.post("/hold")
def hold():
    check_csrf()
    if session.get("demo") or not session.get("scan_moderatable") or not session.get("youtube_auth_cipher") or not session.get("channel"):
        abort(403)
    ids = list(dict.fromkeys(request.form.getlist("ids")))
    choices = {x["id"]: x for x in session.get("results", []) if x.get("flagged")}
    if not ids or len(ids) > 50 or any(cid not in choices for cid in ids):
        abort(400, "Select 1–50 flagged comments from the latest scan")
    if request.form.get("confirm") != "HOLD":
        abort(400, "Type HOLD to confirm the requested moderation action")
    try:
        hold_comments(ids)
        results = session.get("results", [])
        for row in results:
            if row["id"] in ids:
                row["held"] = True
                row["flagged"] = False
        session["results"] = results
        security_store.audit(session["account"]["id"],"manual_hold",str(len(ids)))
        flash(f"YouTube accepted the Hold for Review request for {len(ids)} comments.", "success")
    except requests.RequestException as exc:
        flash(f"The moderation request failed. Verify the status in YouTube Studio before retrying: {exc}", "error")
    return redirect(url_for("index"))


def authorized_queue_job(cx):
    if not session.get("account") or not session.get("channel") or not session.get("youtube_auth_cipher"):
        abort(403, "Sign in and connect your channel first")
    job = queue.current_job(cx, session["account"]["id"], session["channel"]["id"])
    if not job:
        abort(404, "No channel scan exists")
    return job


@app.post("/channel/start")
def channel_start():
    """Create a manual queue. Does NOT scan a single video automatically."""
    check_csrf()
    if not session.get("account") or not session.get("channel") or not session.get("youtube_auth_cipher"):
        abort(403, "Connect your channel")
    try:
        mode, search, options = profile_settings(request.form)
        commerce.require(session['account']['id'], options['profile'])
        if mode != "RepeatOnly":
            source_folder(ORIGINAL)
        ch = get_youtube("/channels",params={"part":"contentDetails","mine":"true","maxResults":50})
        current = next((v for v in ch.get("items", []) if v.get("id") == session["channel"]["id"]), None)
        if not current:
            raise ValueError("Connected channel was not returned by YouTube")
        uploads_id = current["contentDetails"]["relatedPlaylists"]["uploads"]
        with queue.connect() as cx:
            queue.create_job(cx,session["account"]["id"],session["channel"]["id"],
                uploads_id,mode,search,options)
        session["selected_options"] = options
        session["selected_search"] = search if mode == "Text" else ""
        security_store.audit(session["account"]["id"],"queue_created")
        flash("Manual channel queue created. Click Scan First 4 Videos to begin. No comments changed.", "success")
    except (ValueError, RuleConfigError, EngineError, requests.RequestException, KeyError) as exc:
        flash(f"Cannot create channel queue: {exc}", "error")
    return redirect(url_for("index") + "#channel-queue")


def comments_disabled(error):
    response = error.response
    if response is None:
        return False
    if response.status_code == 404:
        return True
    try:
        reasons = {r.get('reason') for r in response.json().get('error',{}).get('errors',[])}
    except (ValueError, KeyError, AttributeError):
        return False
    return response.status_code == 403 and 'commentsDisabled' in reasons


@app.post('/channel/scan-next')
def channel_scan_next():
    """Explicitly start exactly one four-video batch; never start a later batch."""
    check_csrf()
    session.pop('scan_paused_error',None)
    with queue.connect() as cx:
        job=authorized_queue_job(cx)
        options = json.loads(job['options_json'])
        try: commerce.require(session['account']['id'], options.get('profile'))
        except PermissionError as exc: abort(403,str(exc))
        if job['state']!='ready':
            abort(409,'Review the current batch before scanning more videos')
        if not queue.claim_batch(cx,job['id']):
            abort(409,'Scan already in progress')
        try:
            for _ in range(15):
                if len(queue.pending_videos(cx,job['id']))>=queue.BATCH_SIZE or job['discovery_done']:
                    break
                params={'part':'snippet,contentDetails','playlistId':job['uploads_id'],'maxResults':50}
                if job['next_page_token']:
                    params['pageToken']=job['next_page_token']
                page=get_youtube('/playlistItems',params=params)
                queue.add_playlist_page(cx,job['id'],page)
                job=cx.execute('SELECT * FROM jobs WHERE id=?',(job['id'],)).fetchone()
            count=queue.schedule_four(cx,job['id'])
            if not count:
                if job['discovery_done']:
                    cx.execute("UPDATE jobs SET state='complete',scan_started_at=NULL WHERE id=?",(job['id'],))
                    cx.commit()
                    flash('All available uploaded videos have been scanned.','success')
                else:
                    queue.failed_batch(cx,job['id'])
                    flash('No videos found on this playlist page; retry.','error')
            else:
                flash(f'Batch started: {count} video(s) selected. Scanning each video in a separate request.','success')
        except (requests.RequestException,ValueError,RuleConfigError,EngineError,KeyError) as exc:
            queue.failed_batch(cx,job['id'])
            flash(f'Could not start batch: {exc}','error')
    return redirect(url_for('index')+'#channel-queue')

@app.post('/channel/process-one')
def channel_process_one():
    """Process at most ONE video. The browser advances within the selected four only."""
    check_csrf()
    with queue.connect() as cx:
        job=authorized_queue_job(cx)
        try:
            options = json.loads(job['options_json'])
            commerce.require(session['account']['id'], options.get('profile'))
        except PermissionError as exc: abort(403,str(exc))
        if job['state']!='scanning':abort(409,'No active video batch')
        vid=queue.claim_one(cx,job['id'])
        if not vid:
            if queue.finish_four(cx,job['id']):
                flash('Batch complete. Review every match and explicitly approve before Next 4.','success')
            return redirect(url_for('index')+'#channel-queue')
        try:
            commerce.use_scan(session['account']['id'])
            try:
                comments=fetch_video_comments(vid['video_id'])
            except requests.HTTPError as exc:
                if comments_disabled(exc):
                    queue.record_one(cx,job['id'],{'video_id':vid['video_id'],
                        'rows':[],'error':'Comments disabled or inaccessible'})
                    queue.finish_four(cx,job['id'])
                    return redirect(url_for('index')+'#channel-queue')
                raise
            options=json.loads(job['options_json'])
            rows=evaluate_comments(ORIGINAL,comments,owner_id=job['channel_id'],
                owner_name=session['channel']['title'],mode=job['mode'],
                search=job['search'],extra_options=options)
            apply_channel_allowlist(rows,security_store.list_allow(session['account']['id'],job['channel_id']))
            queue.record_one(cx,job['id'],{'video_id':vid['video_id'],'rows':rows,
                'truncated':len(rows)>=MAX_COMMENTS})
            queue.finish_four(cx,job['id'])
        except (requests.RequestException,ValueError,RuleConfigError,EngineError,KeyError) as exc:
            queue.return_one(cx,job['id'],vid['video_id'])
            # Do not silently keep re-posting on failure; operator can resume manually.
            session['scan_paused_error']=str(exc)[:300]
            flash(f'Scan paused for this video: {exc}. Check the error before resuming.','error')
            return redirect(url_for('index')+'#channel-queue')
    return redirect(url_for('index')+'#channel-queue')

@app.post('/channel/resume')
def channel_resume():
    check_csrf()
    with queue.connect() as cx:
        job=authorized_queue_job(cx)
        if job['state']!='scanning':abort(409,'No scan to resume')
    session.pop('scan_paused_error',None)
    flash('Attempting to resume this batch.','success')
    return redirect(url_for('index')+'#channel-queue')

@app.post('/channel/recover')
def channel_recover():
    check_csrf()
    with queue.connect() as cx:
        job=authorized_queue_job(cx)
        recovered=queue.recover_stale(cx,job['id'],minutes=15)
    if recovered: session.pop('scan_paused_error',None)
    flash('Interrupted scan reset; you can retry.' if recovered else
          'Scan still active or not stale (15 minute safety window).','success' if recovered else 'error')
    return redirect(url_for('index')+'#channel-queue')

@app.post("/channel/reviewed")
def channel_reviewed():
    check_csrf()
    if request.form.get('review_complete') != 'on':
        abort(400,"Confirm that you reviewed the comments")
    with queue.connect() as cx:
        job = authorized_queue_job(cx)
        try:
            queue.mark_reviewed(cx,job['id'])
            security_store.audit(session["account"]["id"],"batch_reviewed",str(job["batch_number"]))
            flash("Manual review recorded. You can choose to scan the next four videos.","success")
        except ValueError as exc:
            flash(str(exc),"error")
    return redirect(url_for('index')+'#channel-queue')


@app.post("/channel/hold")
def channel_hold():
    check_csrf()
    if request.form.get('confirm') != 'HOLD':
        abort(400,"Type HOLD to confirm the action")
    ids = list(dict.fromkeys(request.form.getlist('ids')))
    if not ids or len(ids)>50:
        abort(400,"Select 1–50 flagged comments")
    with queue.connect() as cx:
        job = authorized_queue_job(cx)
        if job['state']!='review':
            abort(409,"Current batch is not awaiting review")
        stats = queue.status(cx,job)
        allowed = {r['comment_id'] for r in stats['rows'] if r['flagged']}
        if any(i not in allowed for i in ids):
            abort(400,"One or more comments are not in the current flagged review queue")
        try:
            hold_comments(ids)
            queue.mark_held(cx,job['id'],ids)
            security_store.audit(session["account"]["id"],"manual_hold",str(len(ids)))
            flash(f"YouTube accepted Hold for Review for {len(ids)} selected comments.","success")
        except requests.RequestException as exc:
            flash(f"Hold status uncertain; verify in YouTube Studio before retrying: {exc}","error")
    return redirect(url_for('index')+'#channel-queue')


@app.post("/channel/reset")
def channel_reset():
    check_csrf()
    if request.form.get('confirm')!='RESET':
        abort(400,"Type RESET to delete locally stored channel scan history")
    with queue.connect() as cx:
        authorized_queue_job(cx)
        queue.clear_job(cx,session['account']['id'],session['channel']['id'])
    flash("Local channel queue and stored comments cleared. YouTube comments unchanged.","success")
    return redirect(url_for('index')+'#channel-queue')


def revoke_google_token():
    try:
        auth=load_auth()
        token=auth.get('refresh_token') or auth.get('access_token')
        if token:
            response=requests.post('https://oauth2.googleapis.com/revoke',
                data={'token':token},timeout=12)
            return response.ok
    except (ValueError,requests.RequestException):
        pass
    return False

@app.post('/disconnect')
def disconnect():
    check_csrf()
    account=session.get('account')
    channel=session.get('channel')
    revoked=revoke_google_token() if connected() else False
    if account and channel:
        with queue.connect() as cx:
            queue.clear_job(cx,account['id'],channel['id'])
        security_store.delete_account(account['id'],channel['id'])
    for key in ('youtube_auth_cipher','channel','results','scan_info','demo','scan_moderatable','selected_options'):
        session.pop(key,None)
    flash('Channel disconnected and its queued data cleared. ' +
          ('Google token revoked.' if revoked else
           'Check https://myaccount.google.com/permissions to revoke any remaining access.'),'success')
    return redirect(url_for('index'))

@app.post('/delete-my-data')
def delete_my_data():
    check_csrf()
    if request.form.get('confirm')!='DELETE': abort(400,'Type DELETE to confirm')
    account=session.get('account')
    if not account: abort(403)
    revoke_google_token() if connected() else None
    with queue.connect() as cx:
        queue.clear_account(cx,account['id'])
    security_store.delete_account(account['id'])
    commerce.remove_customer(account['id'])
    firebase_deleted = True
    try:
        firebase_login.delete_customer(account['id'])
    except Exception:
        firebase_deleted = False
        app.logger.exception('Firebase account deletion requires operator follow-up')
    session.clear()
    if firebase_deleted:
        flash('Stored SpamShield data and your Firebase Auth account were deleted. Check your Google permissions for any remaining YouTube grant.','success')
    else:
        flash('Local SpamShield data deleted, but Firebase Authentication account deletion needs operator help. Contact support.','error')
    return redirect(url_for('index'))

CHANNEL_ID_PATTERN = re.compile(r"UC[A-Za-z0-9_-]{22}\Z")
HANDLE_PATTERN = re.compile(r"@[A-Za-z0-9._-]{3,30}\Z")


def resolve_author_channel_id(value: str) -> str:
    """Resolve a channel ID, @handle, or YouTube channel URL to a stable channel ID.

    Never request an arbitrary user-provided URL. Handles are resolved via
    Google's documented channels.list(forHandle=...) endpoint and quota guard.
    """
    value = (value or '').strip()
    if not value:
        raise ValueError('Enter an @handle or YouTube channel ID, or click Trust next to a scanned comment.')
    if len(value) > 200:
        raise ValueError('Channel link or handle is too long.')
    if value.startswith(('https://', 'http://')):
        parsed = urlsplit(value)
        if parsed.hostname not in ('youtube.com', 'www.youtube.com', 'm.youtube.com') or parsed.username or parsed.password:
            raise ValueError('Only youtube.com channel URLs are accepted.')
        parts = parsed.path.strip('/').split('/')
        if len(parts) == 2 and parts[0] == 'channel':
            value = parts[1]
        elif len(parts) == 1 and parts[0].startswith('@'):
            value = parts[0]
        else:
            raise ValueError('Use a youtube.com/@handle or youtube.com/channel/UC... link.')
    if CHANNEL_ID_PATTERN.fullmatch(value):
        return value
    if not HANDLE_PATTERN.fullmatch(value):
        raise ValueError('Use a valid channel ID (UC...) or a YouTube @handle, not a display name.')

    # If the handle appeared in the last scan, reuse the already verified ID.
    for item in session.get('results', []):
        if (item.get('author') or '').strip().casefold() == value.casefold():
            author_id = str(item.get('author_id') or '')
            if CHANNEL_ID_PATTERN.fullmatch(author_id):
                return author_id
    data = get_youtube('/channels', params={'part': 'id', 'forHandle': value})
    items = data.get('items', [])
    author_id = str(items[0].get('id') or '') if items else ''
    if not CHANNEL_ID_PATTERN.fullmatch(author_id):
        raise ValueError('YouTube could not find a channel for this handle.')
    return author_id


@app.post('/allowlist')
def allowlist_update():
    check_csrf()
    if not connected():
        abort(403)
    try: commerce.require(session['account']['id'],'advanced')
    except PermissionError as exc: abort(403,str(exc))
    action = request.form.get('action')
    if action not in ('add', 'remove'):
        abort(400, 'Unknown trusted-author action')
    value = (request.form.get('author_id') or '').strip()
    account_id = session['account']['id']
    channel_id = session['channel']['id']
    try:
        if action == 'remove':
            # No network calls, no handle lookup: an existing stored ID is the
            # authoritative removal target, and must belong to this tenant.
            remove_existing(security_store, account_id, channel_id, value)
            security_store.audit(account_id, 'trusted_author_removed')
            flash('Trusted author removed. They will be considered in new scans.', 'success')
        else:
            author = resolve_author_channel_id(value)
            if author == channel_id:
                raise ValueError('Your channel is already excluded from detection.')
            security_store.update_allow(account_id, channel_id, author, add=True)
            security_store.audit(account_id, 'trusted_author_added')
            flash('Trusted author added. Their comments will be excluded from new scans.', 'success')
    except (ValueError, requests.RequestException) as exc:
        flash('Could not update trusted authors: ' + str(exc), 'error')
    return redirect(url_for('index') + '#settings')

@app.get('/purchase/<plan>')
def purchase(plan):
    if plan not in (*commerce.PLANS, 'trial'):abort(404)
    # A visit to the pricing CTA is an expression of interest, not a payment.
    uid=session.get('firebase_uid')
    commerce.track('trial_interest' if plan=='trial' else 'purchase_intent', uid=uid)
    customer=session.get('account') or {}
    link=commerce.whatsapp_link(WHATSAPP_CHAT_URL,plan,customer.get('email',''))
    if not link:
        flash('WhatsApp sales link is not configured yet. Contact support for plan activation.','error')
        return redirect(url_for('index')+'#pricing')
    return redirect(link,code=302)

@app.post('/analytics/event')
def analytics_event():
    check_csrf()
    if not security_store.rate_allow('analytics',csrf_token(),maximum=30,period=3600):abort(429)
    event=request.form.get('event','')
    if event != 'pricing_view':abort(400)
    commerce.track(event,request.form.get('utm_source',''))
    return '',204

def admin_only():
    if not ADMIN_FIREBASE_UID or session.get('firebase_uid')!=ADMIN_FIREBASE_UID:
        abort(403, 'Administrator only')

@app.get('/admin')
def admin_dashboard():
    admin_only()
    return render_template('admin.html', overview=commerce.overview(),
                           support_email=os.environ.get('SUPPORT_EMAIL',''))

@app.post('/admin/grant')
def admin_grant():
    admin_only()
    check_csrf()
    if request.form.get('confirm')!='GRANT':abort(400,'Type GRANT to confirm')
    customer=commerce.lookup(request.form.get('customer',''))
    if not customer:
        flash('Customer not found. They must sign in with Firebase first.','error')
        return redirect(url_for('admin_dashboard'))
    try:
        kind=request.form.get('kind','')
        plan=request.form.get('plan','')
        days=int(request.form.get('days','0'))
        note=request.form.get('verification_note','')
        expires=commerce.grant(customer['uid'],plan,kind=kind,days=days,note=note)
        security_store.audit(session['firebase_uid'],'admin_grant',f'{kind}:{plan}')
        commerce.track('paid_activated' if kind=='paid' else 'trial_activated')
        flash(f"{customer['email']} activated with {plan} {kind} through {expires[:10]} UTC.",'success')
    except (ValueError,TypeError) as exc:
        flash(str(exc),'error')
    return redirect(url_for('admin_dashboard'))

@app.post('/admin/revoke')
def admin_revoke():
    admin_only()
    check_csrf()
    if request.form.get('confirm')!='REVOKE':abort(400,'Type REVOKE to confirm')
    customer=commerce.lookup(request.form.get('customer',''))
    if customer:
        commerce.revoke(customer['uid'])
        security_store.audit(session['firebase_uid'],'admin_revoke')
        flash('Subscription access revoked.','success')
    else: flash('Customer not found.','error')
    return redirect(url_for('admin_dashboard'))

@app.get('/privacy')
def privacy():
    return render_template('privacy.html',support_email=os.getenv('SUPPORT_EMAIL','Set SUPPORT_EMAIL'),
                           domain=APP_BASE_URL)

@app.get('/terms')
def terms():
    return render_template('terms.html',support_email=os.getenv('SUPPORT_EMAIL','Set SUPPORT_EMAIL'))

@app.get('/open-source-licenses')
def open_source_licenses():
    # Public legal disclosure: no login, no token access, no third-party requests.
    return render_template('licenses.html', support_email=os.getenv('SUPPORT_EMAIL', '').strip())

@app.get('/open-source-licenses/notices.txt')
def third_party_notices():
    return send_file(ROOT / 'THIRD_PARTY_NOTICES.md', mimetype='text/plain; charset=utf-8',
                     as_attachment=False, download_name='THIRD_PARTY_NOTICES.md')

@app.get('/open-source-licenses/gpl-3.0.txt')
def gpl_license_text():
    return send_file(ROOT / 'LICENSE', mimetype='text/plain; charset=utf-8',
                     as_attachment=False, download_name='GPL-3.0.txt')

@app.get('/healthz')
def health():
    return {'status':'ok'},200

@app.post("/logout")
def logout():
    check_csrf()
    session.clear()
    flash("Signed out of SpamShield. You can sign back in using Firebase.", "success")
    return redirect(url_for("index"))



@app.after_request
def secure_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"

    auth_domain = (
        firebase_login.client_config().get("authDomain")
        or "localhost"
    )

    csp = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' https://www.gstatic.com; "
        "connect-src 'self' "
        "https://identitytoolkit.googleapis.com "
        "https://securetoken.googleapis.com "
        "https://www.googleapis.com "
        "https://www.gstatic.com; "
        f"frame-src https://accounts.google.com https://{auth_domain}; "
        "img-src 'self' data: https://www.gstatic.com; "
        "base-uri 'none'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )

    # Additional Google authentication permissions
    # are applied only to the Firebase login page.
    if request.path == "/auth/login":
        csp = csp.replace(
            "script-src 'self' https://www.gstatic.com;",
            "script-src 'self' https://www.gstatic.com "
            "https://apis.google.com;"
        )

        csp = csp.replace(
            "connect-src 'self' ",
            "connect-src 'self' "
            "https://apis.google.com "
            "https://accounts.google.com "
        )

        response.headers["Cross-Origin-Opener-Policy"] = (
            "same-origin-allow-popups"
        )

    response.headers["Content-Security-Policy"] = csp

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    if public_request():
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000"
        )

    return response



if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)
