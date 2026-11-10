"""Verify signed-in customers via Firebase Admin SDK; fail closed if unconfigured."""
from __future__ import annotations
import os
import time


def client_config() -> dict:
    return {
        'apiKey': os.environ.get('FIREBASE_WEB_API_KEY','').strip(),
        'authDomain': os.environ.get('FIREBASE_AUTH_DOMAIN','').strip(),
        'projectId': os.environ.get('FIREBASE_PROJECT_ID','').strip(),
        'appId': os.environ.get('FIREBASE_WEB_APP_ID','').strip(),
    }

def configured() -> bool:
    data=client_config()
    return all(v and 'REPLACE' not in v for v in data.values())

def verify_customer_token(token: str) -> dict:
    if not configured():
        raise RuntimeError('Firebase Authentication is not configured')
    if not token or len(token)>12000:
        raise ValueError('Invalid Firebase token')
    import firebase_admin
    from firebase_admin import auth, credentials
    if not firebase_admin._apps:
        path=os.environ.get('FIREBASE_SERVICE_ACCOUNT_PATH','').strip()
        if path:
            cert=credentials.Certificate(path)
        else:
            cert=credentials.ApplicationDefault()
        firebase_admin.initialize_app(cert, {'projectId':client_config()['projectId']})
    decoded=auth.verify_id_token(token,check_revoked=True)
    signed_in_at=int(decoded.get('auth_time') or 0)
    if signed_in_at > int(time.time()) + 60 or int(time.time())-signed_in_at>5*60:
        raise ValueError('Sign in again. Your Firebase login is not recent enough.')
    provider=(decoded.get('firebase') or {}).get('sign_in_provider')
    if provider != 'google.com':
        raise ValueError('Sign in using your Google account through Firebase')
    if not decoded.get('email_verified') or not decoded.get('email') or not decoded.get('uid'):
        raise ValueError('A verified Firebase account is required')
    return {'id':decoded['uid'], 'email':decoded['email'],
            'name':decoded.get('name') or decoded['email'].split('@',1)[0]}


def delete_customer(uid: str) -> None:
    """Delete a customer's Firebase Auth record; caller must enforce account ownership."""
    if not configured() or not uid:
        raise RuntimeError('Firebase admin credentials required to delete login account')
    import firebase_admin
    from firebase_admin import auth, credentials
    try:
        firebase_admin.get_app()
    except ValueError:
        path=os.environ.get('FIREBASE_SERVICE_ACCOUNT_PATH','').strip()
        credential=credentials.Certificate(path) if path else credentials.ApplicationDefault()
        firebase_admin.initialize_app(credential, {'projectId':client_config()['projectId']})
    auth.delete_user(uid)
