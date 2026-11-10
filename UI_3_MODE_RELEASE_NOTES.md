# SpamShield — Screenshot UI + Three Detection Modes + Trusted-Author Remove Fix

**Built from:** the supplied `SpamShield_Private_Beta_Release_v1.zip`, incorporating the later FastFix changes preserved in the supplied project transcript: canonical local OAuth hostname handling, `@handle`/YouTube URL trusted-author resolution, repeated-line detection, and a Trust this author action.

**Not a new application:** Flask / SQLite / Google Web OAuth / original ThioJoe subprocess adapter / quota controls / manual 4-video review gate are retained. The new UI is based on the supplied cream/forest-green/lime reference image. On the landing page, real buttons open the functional workspace below the screenshot-style sections.

## Detection modes (enforced by the server, not by checkboxes)

| Visible mode | Backend | What it flags |
|---|---|---|
| Normal | Original ThioJoe `Text` mode | The user-entered custom text search only. No duplicate, spam-list, or Sensitive-Smart extras. |
| Advanced | `RepeatOnly` via the existing supplemental rule module | Exact same-author duplicate comments, any length / case-insensitive normalized text; repeated identical lines within one comment; adjacent repeated words; trusted-author exclusions. Cross-video and cross-batch duplicate evaluation in the manual queue remains enabled. |
| Pro | Original ThioJoe `AutoSmart` + original `SensitiveSmart` second pass + combined extras | Original Auto-Smart, original Sensitive-Smart, original curated spam lists, user-entered optional comment terms/username terms/author IDs, exact repeats, repeated words/lines, and implemented conservative reply-thread/contact heuristics. Trusted authors are excluded. |

**Accuracy disclosure:** Pro includes *all currently implemented SpamShield rules*, not a claim that every advanced scan mode from the upstream interactive CLI (including full repost/thread analysis) has been ported. All flagged comments require manual review. The UI uses no subscription/paywall; “Pro” is a detection preset, not a billing tier.

## Trusted author removal fix

- Every trusted author has its **own Remove form**, with CSRF token and the exact stored author ID.
- Removing no longer requires retyping IDs or resolving handles through Google's API.
- Legacy invalid-looking strings already stored in the SQLite allowlist can also be removed.
- Removal is only allowed for records in the current signed-in account **and connected channel**.
- Trust-this-author buttons from comment results submit to a dedicated external form; they no longer submit a HOLD moderation form accidentally.
- Adds/removals are audited. No YouTube moderation occurs during these actions.

## Existing safety behavior preserved

- Google login / YouTube channel authorization through browser OAuth.
- Existing OAuth state, PKCE, CSRF, encrypted tokens, secure sessions and trusted-host handling.
- SQLite per-account queue progress, pause/recovery, maximum four videos per explicit batch.
- The next batch is locked until manual review confirmation.
- HOLD remains an explicit, typed and confirmed action; no automatic holding or deletion.
- YouTube Data API quota accounting, tenant isolation and beta security barriers.

## Installation / applying safely on Windows

1. **Make a full backup** of your currently working `SpamShield_ReleaseCandidate_v1` folder, including its local configuration and persistent data. Your installed code may differ from this uploaded release.
2. Extract the `UpdateOnly` ZIP. Copy its application files into your current `SpamShield_ReleaseCandidate_v1` root, preserving paths (`templates/index.html`, `static/style.css`, etc.). Or extract the `FullProject` ZIP into a **new folder**, then copy your local environment configuration into it privately.
3. **Never overwrite or publish** your existing `.env`, `client_secret*.json`, local encryption keys, OAuth tokens, sessions, or `private_data`. This package includes none of those secrets. Keep `THIOJOE_PATH` pointing to the **existing original upstream source**; do not replace the original repo.
4. Use the SAME local origin in browser and `.env`: `APP_BASE_URL=http://localhost:5000`, `DEPLOYMENT_MODE=local`. Avoid mixing `localhost` and `127.0.0.1` during OAuth.
5. From the project root in PowerShell:
   ```powershell
   .\.venv\Scripts\python.exe -m py_compile app.py filter_profiles.py trusted_creators.py extra_filters.py original_engine_impl.py thiojoe_engine.py
   .\.venv\Scripts\python.exe -m unittest discover -s tests -v
   .\.venv\Scripts\python.exe tools\doctor.py
   .\START_PRIVATE_BETA_WINDOWS.bat
   ```
   If working locally without the startup batch file, run ` .\.venv\Scripts\python.exe app.py ` according to the existing README and `.env`.
6. Open `http://localhost:5000`, click **Explore the UI**, select a mode, test a single video you own, check trusted removal, and test the manual four-video gate.

## Verification performed in this workspace

- `python -m compileall -q .` — passed.
- `python -m unittest discover -s tests -q` — **34 tests passed**, including 12 added tests for profiles and allowlist removal.
- Direct isolated `RepeatOnly` subprocess with identical “Hi” / “HI” comments — flagged both.
- Jinja template render with disconnected and connected/review states — passed.
- Checked parsed HTML for nested forms and CSRF inputs — passed.
- JavaScript syntax check through Node — passed.
- Headless browser `set_content` UI inspection at 1440px and 390px — page rendered; Normal/Advanced/Pro conditional panel toggle tested; no horizontal mobile overflow; trusted buttons target the dedicated form.

**Not tested here:** Starting a real Flask server (the current environment does not have Flask and cannot download packages), live OAuth/YouTube API or moderation requests, live upstream ThioJoe source, or the exact current patch level on your Windows PC. You must re-test those locally before deploying. This is not a certified production release.
