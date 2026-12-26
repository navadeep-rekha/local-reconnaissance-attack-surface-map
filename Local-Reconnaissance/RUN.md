# Execution from the existing Task 02 lab

## 1. Preparation
- Confirm Task 02 is actually isolated and verified before starting. If not, finish Task 02 first.
- Extract this folder and transfer it to Kali before disconnecting.
- While the target is stopped, prepare tools with temporary NAT if needed: `sudo apt update && sudo apt install -y nmap python3 iproute2 docker.io`. Do not run target until NAT and every other adapter are disabled.
- Use Task 02's latest managed lab script. It creates the container named edvyro-legal-lab with the label org.edvyro.local-lab=task-02. This folder includes the same script. Shut down VM and disable all adapters, shared folders/clipboard and port forwarding; start Kali. Complete and sign TASK03-SCOPE.md before the scan.

## 2. Run
From the extracted Task 03 directory in isolated Kali:
```bash
sudo bash scripts/lab.sh start
sudo bash scripts/lab.sh verify
sudo bash scripts/run-recon.sh --authorized
```

The automated run writes a unique folder under evidence/. If local HTTP is not ready, wait briefly and recheck. Do not bypass a failed check. A STOP file or incomplete run does not establish success. The Nmap scope is a single port and literal 127.0.0.1. The script never follows links or redirects, and reads only root and an intentionally absent path. It does not crawl or test input exploitation.

## 3. Manual black-box observations (required by official pack)
Use a dedicated offline browser profile, open http://127.0.0.1:3000 and Developer Tools > Network. Use only fictional own accounts, do not use real credentials or other people's accounts.
- Browse as anonymous, then as two separately created fictional accounts. Record route/path, method, intended audience, input names and location (query/path/body/header), status and discovery basis. Record what you actually observe, not a guessed route. Do not export HAR or request bodies, authorization headers, raw session values, account identifiers or password values.
- Four response types: home, logged-in page, ordinary API response from UI, error or unknown route. Inspect relevant header values, cookie attributes (name, HttpOnly/Secure/SameSite and expiry metadata) and token storage architecture without copying values. If SPA fallback returns 200, document that; do not invent a 404. For a local HTTP lab, absence of HSTS/Secure flags requires context.
- Compare expected and observed behavior only. No unsafe payloads, brute force, access-control bypass or data modification outside normal own-account navigation during reconnaissance.
- Save sanitized text in evidence/browser-route-notes.md, add actual timestamp, route ID, source, and evidence reference. Screenshots are optional; redact private data.

## 4. Source pass
Check the image digest/version in the isolation evidence. Read only matching locally available application code. During preparation while target stopped, stage the official matching release/source in a private folder if feasible; no external downloads during testing. For the installed image you may use read-only Docker copy of compiled source if it exists:
```bash
mkdir -p .private/juice-source
sudo docker --host unix:///var/run/docker.sock cp edvyro-legal-lab:/juice-shop/build/app.js .private/juice-source/app.js
sudo docker --host unix:///var/run/docker.sock cp edvyro-legal-lab:/juice-shop/build/routes .private/juice-source/routes
```
Paths may vary by version. If copy fails, do not guess results: use matching pre-staged upstream source or record the limitation. Read route registrations and middleware; distinguish routes first seen in source from browser observations. Do not execute copied code or transfer data/secrets. Record the exact file/route/method, audience and input names. Juice Shop is larger than EdVyro's sample app; declare unreviewed route coverage honestly.

## 5. Complete report and map
Fill Part A of recon-workbook.xlsx using WORKBOOK-GUIDE.md and the actual run outputs. Add 8+ observation-linked hypotheses, including conditional candidates offered in HYPOTHESES-GUIDE.md only if real evidence exists. Copy the actual automated map into attack-surface.svg and extend with manually observed routes, inputs and user boundaries. Fill recon-summary-template.docx and export as recon-summary.pdf.
Part B is already analyzed; read and understand it before submitting. Do not test fictional dataset addresses.

## 6. Stop, sanitize, upload
```bash
sudo bash scripts/lab.sh stop
sudo ss -ltnp | grep ':3000'
```
Verify lab no longer listening before reconnecting or enabling file sharing. Review evidence and ensure no raw credentials/tokens or real identifiers. See SUBMIT.md.
