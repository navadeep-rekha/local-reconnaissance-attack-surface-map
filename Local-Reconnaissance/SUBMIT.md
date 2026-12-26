# Submission checklist — dashboard Task 03
- [ ] Task 02 actual isolation complete and new Task 03 scope signed.
- [ ] Real local command log and service inventory (only 127.0.0.1:3000).
- [ ] Black-box visitor + two own synthetic accounts; route methods, audiences, inputs, first discovery path.
- [ ] Four response types, metadata and cookie flags, raw values removed.
- [ ] Source pass with matching version and coverage gaps.
- [ ] At least 8 real observation-linked hypotheses, not vulnerability claims.
- [x] Part B fictional scan scope and asset reconciliation; 31 in-scope service hypotheses, two excluded rows; no live scan. Read and verify.
- [ ] Workbook all required fields completed, actual attack surface updated.
- [ ] Official summary exported as recon-summary.pdf; evidence sanitized.
- [ ] QA fixtures not mistaken for lab results; all placeholders explained.
- [ ] Lab stopped before reconnecting; repository view-only or public and link works.

## GitHub upload
Recommended: put the extracted 03-Local-Reconnaissance folder into the existing legal-scope-isolated-lab repository (do not overwrite Task 02 files). From existing repository root on Windows CMD after copying:
```cmd
git add 03-Local-Reconnaissance
git status
git commit -m "Document authorized local reconnaissance and offline scan review"
git push
```
Inspect staged data before committing. If repository was not created yet, create it at github.com/new and connect your local repo before push. Do not publish signatures, account identifiers, secrets or private captures. Submit the folder URL:
https://github.com/navadeep-rekha/legal-scope-isolated-lab/tree/main/03-Local-Reconnaissance
(The URL works only after pushing to that repository.) If reviewer requires a separate repo, use a new public/view-only repository instead.
