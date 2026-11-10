# Release gates — do not enable paid public access until all pass

## Security and infrastructure

- [ ] **Rotate compromised credentials** from the previously shared ZIP: Google OAuth Web client secret and Flask secret; revoke old tokens/consents. The previous ZIP included `.env`, `.sessions` and `.local_flask_secret`.
- [ ] Ensure `.env`, `private_data`, SQLite files, and upstream tokens are NOT in the public document root or any ZIP/repository. Use a dedicated OS account, private file permissions, secrets vault if available.
- [ ] Configure `DEPLOYMENT_MODE=private_beta`, HTTPS `APP_BASE_URL`, fresh `FLASK_SECRET_KEY`, fresh `TOKEN_ENCRYPTION_KEY`, `BETA_ALLOWED_EMAILS`, `SUPPORT_EMAIL`; do not set PUBLIC_RELEASE_ACK until actual approvals.
- [ ] Verify `.env` uses correct original source path on the **server**, not the old Windows PC unless the server is that same PC.
- [ ] Bind Waitress only to 127.0.0.1:5000. Confirm Cloudflare Tunnel points to 127.0.0.1:5000 and port 5000 cannot be accessed directly from Internet.
- [ ] Set Cloudflare Access allowlist, WAF/Turnstile as applicable, TLS, emergency disable route, monitoring and alerting.
- [ ] Test cookies have `Secure`, `HttpOnly`, `SameSite=Lax`; no app debug, no auth code in logs, no exported tokens in tracebacks.
- [ ] Configure daily scheduled `tools/housekeeping.py`; verify 28-day purge of all scanned YouTube API data, plus backups/restore and backup retention.
- [ ] Run an independent security review of Flask code, Google OAuth integration, cross-account separation, SQL injection/XSS/CSRF, WSGI proxy, and third-party dependencies.

## Integration testing (MUST be run on a real authorized test channel)

- [ ] `python tools/doctor.py` passes with no secrets printed; offline `python -m unittest discover -s tests -v` and `python tools/smoke_test.py` pass.
- [ ] Fresh Google Login works using exact HTTPS callbacks; wrong state, wrong PKCE, expired token and revoked permission fail safely.
- [ ] Connect a YouTube channel; verify different Google accounts cannot see one another's queues/comments.
- [ ] Verify upstream engine `AutoSmart`, `SensitiveSmart`, custom text, username, combined and channel ID modes on tagged synthetic samples.
- [ ] Verify original spam lists exist and are loaded: domains, scam accounts, thread phrases. Thread heuristic is additional, NOT full upstream thread analysis.
- [ ] A same-author duplicate `Hi`/`HI`, `A`/`a`, `😊`/`😊` flags BOTH comments; two different authors writing `Hi` do NOT flag on duplicate rule; owner comments excluded.
- [ ] Test across videos 1–4 and later videos 5–8: previously seen duplicate appears again for manual review.
- [ ] Scan First 4, review, then manually approve Next 4; try POSTing Next 4 without review: **409**.
- [ ] Test comments disabled, inaccessible videos, revoked permissions, timeouts, maximum comment limit, interrupted scan recovery and quota exhaustion.
- [ ] Test moderator action only on deliberately designated test comments; select <=50, explicitly type HOLD, verify held status in YouTube Studio. No automatic delete/ban.
- [ ] Test disconnect and delete-my-data independently and confirm records deleted; verify Google token revocation response.
- [ ] Test Chrome, Firefox, Android, desktop layouts and accessibility. Monitor live errors and scan quality over several channels before commercial use.

## Required external approvals and obligations

- [ ] Google Auth Platform sensitive YouTube scope verification and authorized-domain ownership approval. Cloudflare DNS activation is NOT sufficient evidence.
- [ ] YouTube API Services policy/commercial use/compliance audit as applicable; quota and retention compliance, privacy policy and consent.
- [ ] Accurate privacy policy/terms with operator identity, processor disclosures, backup retention, legal review and contact details, including applicable Indian privacy requirements.
- [ ] If monetizing: payment gateway account/KYC, invoices/refunds, India tax review, subscription cancellation and webhook security. **NOT IMPLEMENTED in this beta.**
- [ ] At-scale architecture migration if traffic exceeds private beta scope: asynchronous job worker, shared sessions and tokens, hosted database, distributed locks, job telemetry and disaster recovery.

## Online docs checked on 2026-11-09

- Google web OAuth and verification: https://developers.google.com/identity/protocols/oauth2/web-server and https://developers.google.com/identity/protocols/oauth2/production-readiness/policy-compliance
- YouTube API quota/compliance: https://developers.google.com/youtube/data/guides/quota_and_compliance_audits
- Comment moderation: https://developers.google.com/youtube/data/reference/rest/v3/comments/setModerationStatus
- Playlist enumeration: https://developers.google.com/youtube/data/reference/rest/v3/playlistItems/list
- Developer policies / data retention: https://developers.google.com/youtube/terms/developer-policies
- Flask session/proxy guidance: https://flask-session.readthedocs.io/en/latest/security.html and https://flask.palletsprojects.com/en/stable/deploying/proxy_fix/
- Cloudflare Tunnel: https://developers.cloudflare.com/tunnel/
