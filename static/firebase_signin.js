
// Firebase JS client configuration is public; the service account stays server-side.
// The user authenticates through Firebase; only a verified ID token reaches Flask.
import { initializeApp } from 'https://www.gstatic.com/firebasejs/13.2.0/firebase-app.js';
import { getAuth, GoogleAuthProvider, signInWithPopup, setPersistence, inMemoryPersistence, signOut } from 'https://www.gstatic.com/firebasejs/13.2.0/firebase-auth.js';

const status = document.getElementById('firebase-login-status');
const button = document.getElementById('firebase-google-button');
const csrf = document.getElementById('login-csrf').value;
const config = JSON.parse(document.getElementById('firebase-web-config').textContent);
const auth = getAuth(initializeApp(config));
const provider = new GoogleAuthProvider();
provider.setCustomParameters({prompt:'select_account'});
button.addEventListener('click', async () => {
  button.disabled = true;
  status.textContent = 'Signing in securely…';
  try {
    await setPersistence(auth, inMemoryPersistence);
    const result = await signInWithPopup(auth, provider);
    const token = await result.user.getIdToken(true);
    const form = new FormData();
    form.append('csrf', csrf);
    form.append('id_token', token);
    const response = await fetch('/auth/firebase/session', {method:'POST', body:form, credentials:'same-origin'});
    const payload = await response.json();
    await signOut(auth);
    if (!response.ok || !payload.ok) throw new Error(payload.error || 'Login failed.');
    window.location.assign(payload.next || '/#workspace');
  } catch (error) {
    status.textContent = error.message || 'Could not sign in. Check Firebase settings and try again.';
    button.disabled = false;
  }
});
