# SpamShield — Secure Private-Beta Release Candidate v1

**Purpose:** Flask + HTML YouTube spam review app, wired to the unmodified original filtering functions in [ThioJoe/YT-Spammer-Purge](https://github.com/ThioJoe/YT-Spammer-Purge). The original repository **is not bundled**; point `THIOJOE_PATH` to your own complete checkout on your hosting server.

**Status:** Runnable beta candidate; NOT confirmed production-ready. Unit tests for the queue and extra rules pass offline. Flask/Google OAuth/YouTube integration cannot be run live in the build environment. Do not enable public paid signup until the release gates in `DEPLOYMENT_CHECKLIST.md` pass.

## Features

- Web-based **Google Sign-In** and separate YouTube channel authorization using a **Web OAuth client** (state+PKCE).
- Connect channel and scan videos belonging to that connected channel only.
- Use original **ThioJoe Auto-Smart / Sensitive-Smart**, Text, Username, Name+Text and Channel ID per-comment filter modes.
- Special lists: original domains, accounts, thread phrases; normal rules: keywords, username phrases and specific author channel IDs.
- General rules: same-author exact duplicate **any length**, case-folded and whitespace normalized, including `Hi`/`hi`, `A`/`a`, and emojis; cross-video and retroactive matches across batches.
- **Limited reply-thread heuristic** for grouped suspicious contact requests. This is *not* upstream's complete full-channel repost/thread analysis pipeline.
- **Channel-wide video discovery** via the uploads playlist; exactly four videos per explicitly initiated batch. Each video is fetched in a separate short browser request; progression **within** that batch is automatic. The next four videos NEVER scan until the creator reviews and approves the prior batch.
- Manual select and type **HOLD** to send specified comments to YouTube's Hold for Review queue. No automatic holds, deletes, bans or AI decisions.
- Per-user/channel SQLite queue separation; trusted-author allowlist, manual review history, scan progress and resume after interruption.
- App-side daily quota reservations and account scan rate caps, CSRF validation, strict host config, secure cookies for HTTPS, encrypted server-side OAuth token blobs, restrictive security headers, and private beta email allowlist.
- Account-data deletion, channel disconnect and Google token revocation attempt; 28-day scan-data expiration and housekeeping script.

**Limits:** Default maximum 200 recent comments/replies per video (configurable up to 500); NOT a guarantee that every comment on every video was scanned. Scanning is not a proof of spam. SQLite / CacheLib sessions are suitable for a small single-host private beta, not automatic horizontal scaling. User retention and refund/payment systems are not implemented.

## Windows local development

1. Extract this ZIP in a NEW folder. **Do not copy** `.env`, `.sessions`, or OAuth credentials from the old uploaded ZIP.
2. Python 3.12: double-click `INSTALL_WINDOWS.bat` or run `python -m venv .venv`, activate, then `python -m pip install -r requirements.txt`.
3. Copy `.env.example` to `.env`. Use `DEPLOYMENT_MODE=local` and `APP_BASE_URL=http://localhost:5000` for local testing; configure `THIOJOE_PATH` to the original complete repo folder.
4. Generate **fresh** secrets: `python tools/create_secrets.py` and paste values in `.env` (never share them).
5. Create a **new Google Cloud Web application OAuth client**, enable YouTube Data API v3, and add exact callback URIs:
   `http://localhost:5000/auth/login/callback` and `http://localhost:5000/auth/youtube/callback`.
6. Add yourself as an OAuth test user, put fresh Google Web client credentials in `.env`.
7. Run `python tools/doctor.py`, `python -m unittest discover -s tests -v`, then `python tools/smoke_test.py`. Run `START_PRIVATE_BETA_WINDOWS.bat` or `waitress-serve --listen=127.0.0.1:5000 --threads=4 app:app`.
8. Open `http://localhost:5000`. Test offline original filter self-test, Google login, channel connection and one known-match test comment from a separate owned test account. Never use a real comment for your first moderation test.

## Host behind Cloudflare Tunnel

1. Run this website behind Waitress on `127.0.0.1:5000`; Cloudflare Tunnel connects `https://spamytchecker.dpdns.org` to `http://127.0.0.1:5000`. **Never open port 5000 to the Internet.**
2. Configure `.env`: `DEPLOYMENT_MODE=private_beta`, `APP_BASE_URL=https://spamytchecker.dpdns.org`, `BETA_ALLOWED_EMAILS=<your invited testers>`, `SUPPORT_EMAIL=<contact address>`, fresh `FLASK_SECRET_KEY`, `TOKEN_ENCRYPTION_KEY`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `THIOJOE_PATH` on that server.
3. In Google Cloud, create/update the **Web application** client with exact redirect URIs:
   `https://spamytchecker.dpdns.org/auth/login/callback` and `https://spamytchecker.dpdns.org/auth/youtube/callback`.
4. Place private data outside the publicly served webroot using `SPAMSHIELD_DATA_DIR`. Give only the app's OS user access.
5. Add Cloudflare Access policy to allow only invited beta users before exposing the site. Also keep Google Auth Platform in Testing for the small beta.
6. Schedule daily cleanup: `python tools/housekeeping.py`. On Windows Task Scheduler (daily), or Linux cron/systemd timer.
7. Configure server firewall, OS patching, backups (encrypted and retention-limited), logs that do **not** record OAuth callback codes/tokens, alerting, rate limits and a restore drill.
8. Run full `DEPLOYMENT_CHECKLIST.md`. This is a beta release, not approval from Google/YouTube.

## Testing and authorization warnings

- **Immediately rotate** the Google OAuth client secret and Flask secret from the previously shared ZIP; revoke any previous test tokens or Google grants. Don't re-use old sensitive files.
- OAuth redirect URIs and the `APP_BASE_URL` **must match exactly**, including HTTPS and hostname. The app constructs callback URLs from configured `APP_BASE_URL` rather than trusting forwarded host headers.
- `setuptools==80.9.0` is intentionally pinned for upstream `pkg_resources` compatibility.
- Keep upstream repository intact and writable for `SpamPurge_Resources` generation. If you use a Linux server, install Python and dependencies there and set `THIOJOE_PATH` to the server's path, not your Windows drive path.
- Modifying or hosting GPL-derived code requires attention to redistribution/source/license obligations. See `LICENSE` and `THIRD_PARTY_NOTICES.md`.
- Google consent-domain verification may not accept a third-party shared subdomain for full production. Verify ownership in Google Search Console and the actual OAuth verification flow; owning a Cloudflare zone alone is not evidence of approval.
- No payment gateway is enabled. YouTube API policy, commercial-use interpretation, OAuth scope verification, India data/payment/tax requirements, and public testing are release blockers.

## Known limits and issues

This package has been statically and unit-tested without a live Flask or Google runtime. It cannot be labeled independently penetration-tested. Some upstream original functions and spam lists may change over time; pin and review your upstream checkout. Do not deploy with `flask run --debug`. Default HTTP request CPU/time budgets are bounded but video scans with many replies can still time out or be partial. For large public scale, move scans to a real worker queue, tokens to a dedicated encrypted secrets store, and sessions to Redis or another shared protected backend.

## Open-source acknowledgements and branded UI (2026-11-10)

The public SpamShield homepage has a small, readable **Open-source notices** footer link. Its route is `/open-source-licenses`; full details are in `THIRD_PARTY_NOTICES.md` and `LICENSES/`. This does not remove upstream copyright or license duties. See `LEGAL_AND_BRANDING_RELEASE_NOTES.md` before public or downloadable distribution.
