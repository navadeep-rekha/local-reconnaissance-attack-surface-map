# Local reconnaissance and attack-surface assessment
**Report status: PARTIAL — offline exercise complete; actual local lab execution pending.**

## Executive summary
This project documents the authorized local reconnaissance workflow for OWASP Juice Shop within an isolated Kali VirtualBox guest. The sole planned live destination is 127.0.0.1:3000, pending actual authorization and verification. No live observations are asserted in this draft.

The supplied fictional VidyaLab recording was analyzed offline. It exceeds its authorized /28 range because the recorded command used /27. One out-of-scope host's two service rows were excluded. The remaining 31 open TCP service rows correspond to 10 in-scope hosts marked up; 9 appeared in the register, 1 is unregistered, and 1 registered asset was not seen. Review priorities include unexpected database and monitoring services, anonymous FTP and visible backup metadata, administrative interfaces, SMB signing and asset reconciliation. These are hypotheses and owner-review recommendations, not confirmed exploits.

## Part A — actual local assessment
- Tester / dates / signed scope: [fill actual]
- Exact target / image digest / version: [fill actual from isolation evidence]
- Scope verification: [link real result]
- Services: [link actual service inventory, summarize actual version]
- Black-box route/input inventory: [link actual observations and audience]
- Authenticated/API/error/header/cookie observations: [link actual, sanitized]
- Matching source version / source-only routes / coverage gap: [fill actual]
- At least eight observation-supported hypotheses: [summarize worksheet rows]
- Attack surface diagram: [update and link actual diagram]

## Part B — completed recorded scan exercise
Source: EdVyro fictional training pack, recorded on 1 December 2026. No live testing or remote access occurred.
- Authorized 192.0.2.0/28; actual recorded /27. Scope mismatch to report to fictional technician; excluded rows not analyzed.
- 10 in-scope hosts marked up, 31 in-scope open services. 9 registered seen.
- Unregistered 192.0.2.10; registered 192.0.2.13 not seen. This does not establish service availability or device absence.
- Detailed inventory, hypotheses and proposed owner-only checks: offline/VIDYALAB-ANALYSIS.md and Lab network sheet.
- Suggested next steps: inventory reconciliation, scope-control review, access restriction and configuration review by authorized owner.

## Limitations
No unauthorized testing, exploitation or password guessing performed. Automated subset cannot establish all application routes or authenticated behavior. Product versions are observations only, not proof of known vulnerabilities. Part A must be performed and recorded before submission. Complete the official summary Word template using the actual results, then export PDF.
