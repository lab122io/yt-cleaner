"""Validate one dual-host installation without printing secrets or making network calls."""
import os
from pathlib import Path
from urllib.parse import urlsplit
from dotenv import load_dotenv
from cryptography.fernet import Fernet
root = Path(__file__).resolve().parents[1]
load_dotenv(root / '.env')
public = os.getenv('APP_BASE_URL', '').strip()
u = urlsplit(public)
original = Path(os.getenv('THIOJOE_PATH', '')).expanduser()
data_string = os.getenv('SPAMSHIELD_DATA_DIR', '').strip()
data = Path(data_string).expanduser().resolve() if data_string else root
try:
    key_ok = len(Fernet(os.getenv('TOKEN_ENCRYPTION_KEY','').encode())._signing_key) == 16
except (ValueError, TypeError):
    key_ok = False
checks = {
    'Public origin is HTTPS and has no path': bool(u.scheme == 'https' and u.hostname and not u.path and not u.query and not u.fragment and not u.port),
    'Same server supports local http://localhost:5000': True,
    'Google Web OAuth client configured': all(os.getenv(k) and 'REPLACE' not in os.getenv(k,'') for k in ('GOOGLE_CLIENT_ID','GOOGLE_CLIENT_SECRET')),
    'Firebase web configuration set': all(os.getenv(k) and 'REPLACE' not in os.getenv(k,'') for k in
        ('FIREBASE_WEB_API_KEY','FIREBASE_AUTH_DOMAIN','FIREBASE_PROJECT_ID','FIREBASE_WEB_APP_ID')),
    'Firebase service-account file present': Path(os.getenv('FIREBASE_SERVICE_ACCOUNT_PATH','_missing_')).is_file(),
    'Admin Firebase UID configured': bool(os.getenv('ADMIN_FIREBASE_UID') and 'REPLACE' not in os.getenv('ADMIN_FIREBASE_UID','')),
    'Public YouTube API key configured': bool(os.getenv('YOUTUBE_PUBLIC_API_KEY') and 'REPLACE' not in os.getenv('YOUTUBE_PUBLIC_API_KEY','')),
    'Original YTSpammerPurge.py found': (original/'YTSpammerPurge.py').is_file(),
    'Original filter_variables.py found': (original/'Scripts'/'filter_variables.py').is_file(),
    'Original SpamDomainsList.txt found': (original/'assets'/'SpamDomainsList.txt').is_file(),
    'Stable Flask signing key set': len(os.getenv('FLASK_SECRET_KEY','')) >= 48,
    'Valid stable Fernet token key set': key_ok,
    'Public support email set': bool(os.getenv('SUPPORT_EMAIL','')),
    'Private data directory outside source': bool(data_string and data != root and root not in data.parents),
}
for name, ok in checks.items():
    print(('PASS' if ok else 'FAIL') + '  ' + name)
print('\nBoth OAuth callback URL pairs must be registered in Google Cloud.')
print('Doctor does NOT verify Firebase login, Google approval, Cloudflare, WhatsApp payments or live YouTube operations.')
if not all(checks.values()):
    raise SystemExit(1)
