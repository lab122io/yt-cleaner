r"""One-time, narrowly scoped repair for SpamShield Firebase login CSRF 400s.

Run from your SpamShield_ReleaseCandidate_v1 directory:
    .\.venv\Scripts\python.exe FIX_SpamShield_Firebase_CSRF.py

Creates a timestamped backup of app.py, edits only the session-cookie reader
and login session-ID rotation ordering, and validates Python syntax before writing.
Does not read or alter .env, Firebase credentials, OAuth tokens, or databases.
Compatible with the existing Flask-Session 0.8 CacheLib interface.
"""
from __future__ import annotations

import ast
import os
from pathlib import Path
import shutil
import sys
import tempfile
from datetime import datetime, timezone

HERE = Path(__file__).resolve().parent
APP_FILE = HERE / "app.py"
MARKER = "# SPAMSHIELD_HOST_AWARE_SESSION_FIX_V1"

# Flask-Session 0.8 calls get_cookie_name() when saving a session, but its
# open_session() directly reads app.config['SESSION_COOKIE_NAME']. The original
# SpamShield code overrides get_cookie_name() per hostname, so on localhost
# it saved 'spamshield_local' and then tried to re-open '__Host-spamshield'.
# This replacement keeps the original cookie properties and uses the same
# hostname policy during both opening and saving, without modifying global
# Flask config during concurrent requests.
PATCH = '''\n# SPAMSHIELD_HOST_AWARE_SESSION_FIX_V1\n# Flask-Session 0.8 open_session reads the static config cookie name instead of\n# calling get_cookie_name(). Use a matching cookie name on both read and write.\n# Distinct host-only cookies are kept for local HTTP vs public HTTPS requests.\nfrom types import MethodType as _SpamShieldMethodType\nfrom itsdangerous import BadSignature as _SpamShieldBadSignature\n\ndef _spamshield_host_aware_open_session(self, flask_app, incoming_request):\n    incoming_host = (urlsplit('//' + incoming_request.host).hostname or '').casefold()\n    cookie_name = '__Host-spamshield' if incoming_host == PUBLIC_HOST else 'spamshield_local'\n    session_id = incoming_request.cookies.get(cookie_name)\n    if not session_id:\n        session_id = self._generate_sid(self.sid_length)\n        return self.session_class(sid=session_id, permanent=self.permanent)\n    if self.use_signer:\n        try:\n            session_id = self._unsign(flask_app, session_id)\n        except _SpamShieldBadSignature:\n            session_id = self._generate_sid(self.sid_length)\n            return self.session_class(sid=session_id, permanent=self.permanent)\n    saved_data = self._retrieve_session_data(self._get_store_id(session_id))\n    if saved_data is not None:\n        return self.session_class(saved_data, sid=session_id)\n    session_id = self._generate_sid(self.sid_length)\n    return self.session_class(sid=session_id, permanent=self.permanent)\n\napp.session_interface.open_session = _SpamShieldMethodType(\n    _spamshield_host_aware_open_session, app.session_interface\n)\n# END_SPAMSHIELD_HOST_AWARE_SESSION_FIX_V1\n'''

COOKIE_HOOK = "app.session_interface.get_cookie_secure = lambda app: public_request()"
OLD_REGEN = "        session.clear()\n        app.session_interface.regenerate(session)"
NEW_REGEN = "        # Rotate the server-side session ID before clearing authenticated state.\n        # Flask-Session regenerate() is a no-op on an empty session.\n        app.session_interface.regenerate(session)\n        session.clear()"


def main() -> int:
    if not APP_FILE.is_file():
        print(f"ERROR: app.py was not found in {HERE}")
        print("Move this repair script into the folder containing your actual app.py.")
        return 2
    original = APP_FILE.read_text(encoding="utf-8")
    if MARKER in original:
        print("ALREADY FIXED: The host-aware session patch is present in app.py.")
        print("Restart SpamShield, then test http://localhost:5000/auth/login")
        return 0
    if original.count(COOKIE_HOOK) != 1:
        print("ERROR: Could not find the expected Flask-Session cookie hook exactly once.")
        print("No changes made. Your app.py differs from the supplied release; obtain a tailored patch.")
        return 3
    if original.count(OLD_REGEN) != 1:
        print("ERROR: Could not find the expected Firebase session regeneration code exactly once.")
        print("No changes made; will not overwrite or guess changes in your current app.py.")
        return 4
    amended = original.replace(COOKIE_HOOK, COOKIE_HOOK + PATCH, 1)
    amended = amended.replace(OLD_REGEN, NEW_REGEN, 1)
    try:
        ast.parse(amended, filename=str(APP_FILE))
        compile(amended, str(APP_FILE), 'exec')
    except SyntaxError as error:
        print(f"ERROR: Patched Python failed syntax validation: {error}")
        print("No changes made.")
        return 5
    timestamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_UTC')
    backup = HERE / f'app.py.before_firebase_csrf_fix_{timestamp}.bak'
    if backup.exists():
        print('ERROR: Backup filename conflict. No changes made.')
        return 6
    shutil.copy2(APP_FILE, backup)
    # Atomic replacement minimizes risk of truncation during Windows file writes.
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', newline='\n',
                                         prefix='app_fixed_', suffix='.py',
                                         dir=str(HERE), delete=False) as tmp:
            tmp.write(amended)
            tmp_path = Path(tmp.name)
        os.replace(tmp_path, APP_FILE)
        tmp_path = None
    except OSError as error:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        print(f'ERROR: Could not replace app.py: {error}')
        print(f'Backup remains available at: {backup.name}')
        return 7
    print('SUCCESS: Updated existing app.py; no other project files changed.')
    print(f'BACKUP: {backup.name}')
    print('Fixed: localhost/public cookie-name mismatch in Flask-Session 0.8.')
    print('Fixed: authenticated session ID rotation before clearing old session.')
    print('CSRF checks remain enabled. Firebase and YouTube credentials untouched.')
    print('NEXT: Restart SpamShield and test http://localhost:5000/auth/login')
    return 0


if __name__ == '__main__':
    sys.exit(main())
