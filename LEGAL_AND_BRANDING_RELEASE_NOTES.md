# SpamShield — unified discreet-attribution legal/branding update

Date: 2026-11-10. Based on `SpamShield_Exact_UI_3Modes_Full_Project.zip`.

## Changes
- Replaced promotional third-party names in the public homepage footer with an unobtrusive but legible `Open-source notices` link. No change to fonts, colors, hero or three detection cards.
- Renamed the user-facing missing-engine warning to `SpamShield detection engine not configured`, keeping the `THIOJOE_PATH` technical setting for diagnosis.
- Added `/open-source-licenses`, `/open-source-licenses/notices.txt`, `/open-source-licenses/gpl-3.0.txt` Flask routes and a matching themed legal page.
- Expanded `THIRD_PARTY_NOTICES.md`; included full GPL-3.0 and relevant MIT notice texts as reference materials in `LICENSES/`. Note that the original upstream checkout is **not bundled** in this ZIP.
- Added YouTube Terms and Google Privacy links to existing beta Terms/Privacy templates. These are **not** sufficient by themselves for public commercial legal clearance.
- Kept all existing Python scanning, Google OAuth, SQLite, trusted authors, three modes, manual four-video queue, review gate and Hold for Review behavior untouched except three read-only legal GET endpoints.

## How to apply
1. Back up your entire existing `SpamShield_ReleaseCandidate_v1` folder and `private_data` separately.
2. Extract this ZIP alongside your backup or carefully copy the updated files into your current folder.
3. Preserve your existing `.env`, configured `THIOJOE_PATH`, token encryption keys, sessions, queues, and protected data outside the source folder. The ZIP contains **no actual credentials**.
4. Run your existing Windows `TEST_WINDOWS.bat` and `tools/doctor.py` in your installed Python environment.
5. Open `http://localhost:5000/open-source-licenses`; verify notices and footer link, then retest Sign-in, Scan, Trust, Remove, review gate and manual HOLD on a test channel.

## Must still be completed before distributing a runnable engine or charging customers
- Pin the exact installed source commits for `YT-Spammer-Purge` and `YT-Spam-Lists`; preserve all original in-file and nested license notices and actual changes.
- Generate a resolved dependency license inventory (including transitive packages and base images, if used) and attach those source/version-specific notices as required.
- Identify Unicode data snapshot/license and the provenance of downloaded external domain data. Third-party MIT reference texts here do not supersede the authoritative notices supplied with each upstream version.
- Perform legal review of GPL combined-work/corresponding-source obligations for distributed source ZIP, executable or Docker products. Server-only SaaS differs from distributing GPL code.
- Complete Google OAuth verification, applicable YouTube API permission/commercial-policy review, finalized Privacy/Terms, security tests and data retention review.

This is a code-and-notice preparation release, NOT a claim of full licensing compliance or commercial approval.
