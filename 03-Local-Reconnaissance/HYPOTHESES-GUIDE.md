# Candidate questions — all untested, use only if actual observation exists
These are prompts to help create at least eight grounded hypotheses; they are not findings. Replace each condition with exact evidence ID, route or header and actual audience. Risk priority = exposure (anyone 3, logged in 2, privileged 1) × potential impact (high 3, medium 2, low 1). No scores until evidence supports the audience and context. Use OWASP 2021 names as in official workbook.

| Candidate | Observation required | OWASP 2021 | Safe next verification (future approved scope) |
|---|---|---|---|
| H01 | UI exposes synthetic object identifier | A01 Broken Access Control | Review ownership validation in matching code; compare own-account expected access. |
| H02 | Privileged function exists in source | A01 Broken Access Control | Review server role-check enforcement; avoid unauthorized access. |
| H03 | Input displayed in UI or response | A03 Injection | Review encoding and validation; use plain harmless markers only. |
| H04 | Authentication endpoint/form observed | A07 Identification and Authentication Failures | Review login throttling and session management configuration; no guessing. |
| H05 | Cookie or token mechanism observed | A07 Identification and Authentication Failures | Inspect storage/flags and logout lifecycle with own synthetic account. |
| H06 | CSP/framing/header missing or weak in a specific response | A05 Security Misconfiguration | Review applicable response policy; context such as local HTTP matters. |
| H07 | Version banner or dependencies identified | A06 Vulnerable and Outdated Components | Compare installed version and vendor advisories later; version alone not a vulnerability. |
| H08 | Error behavior or server diagnostics observed | A05 Security Misconfiguration | Review error handler and whether sensitive information is disclosed. |
| H09 | Cross-origin policy observed | A05 Security Misconfiguration | Review expected allowed origins in matching source. |
| H10 | Sensitive synthetic action observed | A09 Security Logging and Monitoring Failures | Review logging design; avoid publishing actual account information. |

Not all candidates must apply. Write hypotheses from the actual mapped routes and metadata; use alternative observations if any above are absent.
