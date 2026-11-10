# SpamShield — third-party copyright and open-source notices

**Release notice date:** 10 November 2026  
**Product:** SpamShield (independently branded; not endorsed by upstream developers).  
**Scope:** The Python Flask release candidate ZIP in this directory; upstream filtering source and its auxiliary data files must be installed separately by the operator and are **not included** in this ZIP.

This document provides known source attribution and directs operators to additional original license files. It does **not** certify every downloaded runtime dependency or upstream file, and does not replace the exact original copyright notices. Preserve all existing file-level notices. Before creating a downloadable installer/container with upstream code or dependencies, audit and include all corresponding notices, licenses and source obligations.

## 1. Primary original filtering engine — GPL-3.0

- **Project:** YT-Spammer-Purge — https://github.com/ThioJoe/YT-Spammer-Purge
- **Authors/copyright:** ThioJoe and individual upstream contributors, as indicated in the original repository's source files and history.
- **License:** GNU General Public License, version 3 (`GPL-3.0`), see this package's `LICENSE` and `LICENSES/GPL-3.0.txt`.
- **Use:** The separate original engine supplies backend filtering functions. SpamShield executes it through `thiojoe_engine.py` / `filter_worker.py` / `original_engine_impl.py` using the operator's `THIOJOE_PATH` checkout. The integrated manual-review and three-mode UI is a separate SpamShield implementation.
- **Version:** The upstream checkout is not bundled or pinned in this ZIP. The operator **must record** the actual Git commit, preserved notices, and any source modifications before distributing it.
- **No affiliation:** Original authors have not endorsed or sponsored SpamShield.

**Redistribution reminder:** Providing copies of GPL-covered code or a modified/combined GPL-covered work invokes the GPL's relevant conditions, potentially including full corresponding source and appropriate modification notices. Operating a hosted server without distributing backend copies is generally different. Subprocess use alone does not guarantee separation from GPL coverage.

## 2. Confusable character detection — MIT

- **Project:** `woodgern/confusables` — https://github.com/woodgern/confusables
- **Original copyright:** Copyright (c) 2019 Nathan Woodger.
- **License:** MIT, full reference text in `LICENSES/MIT-Confusables-Nathan-Woodger.txt`.
- **Upstream notice:** `Scripts/confusablesCustom/Note About This Module & License.txt` in the original YT-Spammer-Purge checkout. Preserve this original file verbatim and preserve any applicable custom-mapping provenance.
- **Distribution:** Keep copyright/permission/disclaimer notice when conveying relevant MIT-covered code or substantial parts.

## 3. Curated spam data — MIT

- **Project:** YT-Spam-Lists — https://github.com/ThioJoe/YT-Spam-Lists
- **Copyright:** Copyright (c) 2021 ThioJoe.
- **License:** MIT, full reference text in `LICENSES/MIT-Spam-Lists-ThioJoe.txt`.
- **Relevant data:** `SpamDomainsList.txt`, `SpamAccountsList.txt`, `SpamThreadsList.txt`, where present in the separately installed source or updated at runtime.
- **Distribution:** Preserve the repository's original `LICENSE` with the list copies or substantial portions.

## 4. Adapted community downloader — MIT

- **Project:** Egbert Bouman's `youtube-comment-downloader` — https://github.com/egbertbouman/youtube-comment-downloader
- **Copyright:** Copyright (c) 2015 Egbert Bouman.
- **License:** MIT; full reference text in `LICENSES/MIT-YouTube-Comment-Downloader-Egbert-Bouman.txt`.
- **Scope:** The original YT-Spammer-Purge checkout includes `Scripts/community_downloader.py`, which acknowledges adapted code. This release does **not** bundle that original script; confirm whether your deployed engine uses or distributes it.

## 5. Unicode confusables data and other external data

- **Original path:** `Scripts/confusablesCustom/assets/confusables.txt` (separate upstream checkout).
- **Copyright:** The inspected upstream data header identifies © 2022 Unicode, Inc.; this may vary with the installed snapshot.
- **Terms:** https://www.unicode.org/terms_of_use.html and the data's exact embedded notice. Preserve header and applicable version-specific terms when using/distributing the data.
- **Other provenance to verify:** root-zone domain data and generated/derived mappings. The relevant original files must be inspected in the deployed upstream checkout.

## 6. Python dependencies

The current `requirements.txt` specifies packages including Flask, Flask-Session, cryptography, google-auth-oauthlib, google-api-python-client, requests, Waitress, regex, RapidFuzz, Levenshtein, setuptools and more. Their licenses vary; notably `Levenshtein` is listed as **GPL-2.0-or-later** by the package maintainers. This file is an attribution inventory, **not** an assertion of a resolved set of installed packages.

If distributing bundled wheels, executables, containers or vendored code, obtain actual resolved versions and all individual copyright/NOTICE/license files, including transitive packages; make the corresponding sources available where legally necessary. Do not assume GPL-3.0 replaces MIT, Unicode, MPL or other separate notices.

## 7. Copyright, no-warranty and licensing information

All trademarks and copyrights of third-party projects remain with their owners. Project names are used only to identify source and license. GPL-covered components are supplied without warranty except as stated in their license; the right to copy/redistribute them is governed by that license. The SpamShield paid service, if offered, has distinct terms of service and does not imply third-party endorsement.

**Public site legal links:** `/open-source-licenses`, `/open-source-licenses/gpl-3.0.txt` and `/open-source-licenses/notices.txt`.  
**Developer release checklist:** `LEGAL_AND_BRANDING_RELEASE_NOTES.md` and `DEPLOYMENT_CHECKLIST.md`.

For questions, use the support contact configured by the SpamShield operator (`SUPPORT_EMAIL`); no personal address is embedded in this distribution.
