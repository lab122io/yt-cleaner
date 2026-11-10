# SpamShield v1 — Validation report

**Build date:** 2026-11-09. **Classification:** invite-only PRIVATE BETA release candidate; not approved/verified for unrestricted public paid use.

## Performed in the build environment

- Python syntax compilation: **PASS** (`python -m compileall -q .`).
- Offline unit tests: **22/22 PASS** (`python -m unittest discover -s tests -q`). Tests cover queued batch claims, mandatory review and access separation, exact duplicates including one-character and emoji matches, cross-batch retroactive matches, whitelist/owner protection, API usage and rate bookkeeping, scanner safety, and comment URL parsing.
- HTML Jinja template parse: **PASS** for index, privacy and terms templates (parser-only verification).
- ZIP archive CRC and file listing: **PASS** (see final build command report).
- Secret file exclusion: **PASS** (ZIP contains only `.env.example`, not `.env` or `.sessions`, credentials, OAuth tokens, SQLite databases or server data).
- Offline demo fix: source code no longer assumes a logged-in account to display synthetic samples in localhost mode. Private-beta self-test is gated to signed-in users.

## Not performed (must be verified before launch)

- Flask HTTP test client: **NOT RUN** here (Flask, Flask-Session, Google OAuth dependencies unavailable in this environment; external dependency installation blocked).
- Actual ThioJoe Python engine import and filter execution: **NOT RUN** here (complete upstream source is not bundled into this release). Use your local complete source and run original Text self-test.
- Live Google Web OAuth / PKCE sign-in / token refresh: **NOT RUN** here (requires your fresh client credentials and consent).
- Live YouTube pagination, owner checks, scanning, Hold for Review: **NOT RUN** here (requires your own test channel and authorizations).
- Cloudflare Tunnel, Access policy, TLS reverse proxy, performance/load testing, vulnerability scanning, independent penetration testing: **NOT RUN** here.
- Google OAuth verification, YouTube API Services commercial compliance review and paid billing: **NOT APPROVED / NOT IMPLEMENTED**.

## Release guidance

The Windows install scripts and website are provided for deployment to an invite-only beta only after `tools/doctor.py`, unit tests, `tools/smoke_test.py`, live OAuth and a controlled test-channel scan succeed on the hosting server. The domain being reachable does not prove that the application is secure, verified, or production-ready.

Read `DEPLOYMENT_CHECKLIST.md` and `README.md`. **Rotate the previously exposed client and Flask secrets, revoke old authorizations and never reuse sessions from your previous uploaded ZIP.**
