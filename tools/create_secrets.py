"""Print NEW secrets. Paste them into .env on your own machine. Do not share output."""
import secrets
from cryptography.fernet import Fernet
print('FLASK_SECRET_KEY='+secrets.token_hex(48))
print('TOKEN_ENCRYPTION_KEY='+Fernet.generate_key().decode('ascii'))
print('Treat both lines as passwords; NEVER send them in chat or upload them.')
