# Local Reconnaissance and Attack Surface Map
**EdVyro dashboard Task 03 / domain Task 2** — standalone folder for the existing authorized local security assessment.

## Status
- **Part B (fictional VidyaLab recorded-scan analysis): completed.** See [offline analysis](offline/VIDYALAB-ANALYSIS.md) and the populated Lab network sheet in recon-workbook.xlsx.
- **Part A (your local Juice Shop): pending actual execution.** No scan results, signatures, cookies, accounts or screenshots are fabricated. [Planned topology](attack-surface.svg) must be replaced or updated with actual observations.

## What to submit
1. recon-workbook.xlsx — Part B filled, Part A ready for actual observations (see [workbook guide](WORKBOOK-GUIDE.md)).
2. Actual attack-surface.svg or PNG and sanitized evidence in evidence/.
3. Recon summary PDF exported from the completed official Word template.
4. Signed Task 03 scope addendum (share privately if signature is sensitive).

## Start in Kali
Read [RUN.md](RUN.md), complete [TASK03-SCOPE.md](TASK03-SCOPE.md), and keep all VirtualBox adapters disabled. Use the same managed Juice Shop container from Task 02.
```bash
sudo bash scripts/run-recon.sh --authorized
```
Run only after signing scope, verifying the target, and having installed dependencies during offline-lab preparation. This script has no target parameter: only loopback TCP 3000 is permitted. It uses the previous Task 02 managed-container verifier and retains selected sanitized observations instead of full responses. Follow the manual steps for authenticated, API and source-only observations. Do not submit an incomplete or failed run as completed.

## Structure
- scripts/ — fixed-scope collector and Task 02 verifier
- offline/ — completed analysis derived from official fictional source, not live scans
- tests/ — safe local QA; not student evidence
- [QA review](QA-REVIEW.md) and [report draft](RECON-SUMMARY-DRAFT.md) — offline findings complete, live section pending
- evidence/ — actual local outputs to collect

## Attribution
Official original task pack, workbook and summary template: https://edvyro.in/datasets/project-packs/ethical-hacking/edvyro-ethical-hacking-task-2.zip
EdVyro project materials state that supplied fictional materials may be reused in submission/portfolio; the workbook's Part B is filled from recorded source. The offline source checksums are in offline/vidyalab-in-scope.json.
OWASP Juice Shop: https://github.com/juice-shop/juice-shop
