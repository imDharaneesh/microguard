# Demo video (5 minutes)

Record at 1080p. Increase the terminal font size. Keep the browser zoom at 125%.

| Time | Show | Say (roughly) |
|---|---|---|
| 0:00–0:30 | Title slide or README top | "Scanners flood teams with alerts nobody can trust. MicroGuard only blocks a pull request when it has *proved* the bug is real, and it brings the fix and a signed receipt." |
| 0:30–1:00 | `demo-app/app.py` in an editor | Point to the four planted bugs: invoice read with no owner check, admin delete with no login, search built with an f-string, a live-looking key in the code. "Its own tests all pass — CI would happily merge this." Run `pytest -q demo-app/tests` (7 pass). |
| 1:00–2:15 | Terminal: `microguard scan demo-app --patch fix.diff` | Walk the stage log as it prints: detect (5 suspects) → prove (exploit tests ran, 5 confirmed) → fix + verify (11 tests pass after the fix) → decide BLOCK → receipt signed. "Every finding was confirmed by running an attack, not by guessing." |
| 2:15–3:15 | Browser: `microguard serve` → http://localhost:8000 | Open the SQL injection finding: before/after proof, the generated exploit test, risk factors, the four cited controls (OWASP, ASVS, NIST SSDF, ISO 27001), the diff. Scroll to the combined fix. Click **Verify signature** → valid. |
| 3:15–3:45 | Terminal: `microguard verify-chain`, then edit one byte of a receipt in the database (or run `pytest -q tests/test_policy_receipts.py -k tamper`) | "Receipts are hash-chained and append-only. Change one byte and verification fails." |
| 3:45–4:30 | GitHub PR (if the App is set up) or `docs/BENCHMARK.md` | Show the red **MicroGuard** check and the fix PR into the author's branch. Then the benchmark table: 30/30 planted bugs proven vs 13/30 reported by Semgrep alone, 0 safe apps wrongly blocked, 30/30 fixes verified, ~4 s per repo. |
| 4:30–5:00 | Architecture diagram | "Self-hosted: code goes only to your own model through LiteLLM, or no model at all in offline mode. Untrusted code runs in a no-network sandbox. OPA decides; Sigstore-style receipts prove it." Close on the one-line pitch. |

## Before recording

- Fresh data: delete `./data` so the dashboard shows one clean scan.
- Run the scan once beforehand so packages are warm (first run is slower).
- If showing GitHub: create the demo repository and PR in advance; the check takes 20–60 seconds.
- Mention the AI-usage disclosure (`docs/AI_USAGE.md`) in the description or at the end.
