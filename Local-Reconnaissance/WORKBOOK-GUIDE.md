# Fill Part A after your run

The original workbook has been adapted: old example command and hypothesis were cleared, target instructions updated, and Lab network populated. Summary formulas remain live. No Part A observation is filled until a real run.

| Sheet | Fill from |
|---|---|
| Command log | evidence/run-.../command-log.md; add manual browser and source actions in chronological order. Exact target = 127.0.0.1:3000. Include UTC or actual local time. |
| Services | service-inventory.json and isolation-before.txt; record host, TCP port, identified/unknown service, product/version, evidence. Do not guess Nmap product if not identified; image version is distinct. |
| Routes and inputs | http-observations.json for root/unknown response and passive references; browser-route-notes.md and source-route-notes.md for actual paths. Mark references not actually requested as markup references, not confirmed route. Mark Source code only when first found there. |
| Headers and cookies | http-observations.json plus manual logged-in, API and genuine error/fallback response observations; cookie names/flags only. Gap Yes/No only when justified; leave uncertain gaps blank with note. |
| Hypotheses | 8+ evidence-linked risk questions with OWASP 2021 category, audience exposure 1–3, impact if true 1–3, safe next verification and status untested. Scores use existing formulas. See HYPOTHESES-GUIDE.md. |
| Lab network | Filled from provided fictional dataset: 31 hypotheses, two excluded service rows from one outside-range host. Do not reinterpret as results of your own lab. |
| Summary | Recalculate after entering actual rows; before a real run zero Part A counts mean pending, not pass. |

Do not copy example results from the original pack or QA fixtures. For the Word recon-summary template, replace any old port 4871, sample names and counts. Fill target/version, scope, route/service/header observations, highest hypotheses and evidence, source coverage, and Part B counts, scope mismatch, missing/unregistered devices. Export to PDF. The report is incomplete until actual local observations are added.
