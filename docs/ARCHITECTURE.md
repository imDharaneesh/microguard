# Architecture

![architecture](images/architecture.png)

## Flow of one pull request

1. **GitHub → API.** GitHub sends a `pull_request` webhook (opened, synchronize, reopened, ready_for_review) to `POST /webhooks/github`. The API checks the `X-Hub-Signature-256` HMAC against `GITHUB_WEBHOOK_SECRET` (constant-time compare) and returns 202 straight away.
2. **Queue.** The job goes on a Redis queue (RQ) and a worker picks it up. Without Redis it runs in a background thread, which is fine for development.
3. **Worker.** It posts an *in progress* check run, fetches the exact head commit into a temporary folder, and runs the pipeline on the files changed in the PR.
4. **Pipeline.** Seven stages in a fixed order (Chain of Responsibility, `microguard/pipeline/stages.py`). Each stage reads and writes one `ScanContext`, logs what it did and records its time.
5. **Result.** The check run finishes as `success` (ALLOW), `action_required` (REVIEW) or `failure` (BLOCK), with a markdown summary. On BLOCK with a verified fix, a fix PR is opened *into the author's branch*. MicroGuard never merges.

The CLI (`microguard scan`), the HTTP API (`POST /v1/scans`) and the MCP tool (`check_change`) all call the same `run_pipeline`.

## The stages

| Stage | Module | Key behaviour |
|---|---|---|
| Detect | `ai/context_builder.py`, `ai/detector.py`, `scanners/runners.py` | AST route slices (method, path, params, auth decorators, SQL calls and how they are built, owner checks, request input, outbound calls). Deterministic heuristics + Semgrep + secret scan + pip-audit. Optional LLM review via LiteLLM with temperature 0, strict pydantic schema, secrets redacted, and code passed as data with an injection guard. Results are merged and de-duplicated. |
| Prove | `exploits/templates.py`, `sandbox/runner.py` | One pytest file per finding, written to describe the *safe* behaviour. On vulnerable code it fails with the marker `MICROGUARD_EXPLOIT_SUCCEEDED` → **confirmed**. Secrets are proven by a known pattern or a high-entropy value; library CVEs by CISA KEV. No template or no app profile → **unconfirmed** (goes to REVIEW). |
| Prioritise | `risk/engine.py` | `risk = severity × proof × exposure × data_value × 10`. Proof is 1.0 if confirmed, 0.3 if not. Library CVEs use EPSS and KEV, cached on disk, with an offline fallback. |
| Fix + Verify | `fixes/templates.py`, `pipeline/stages.py` | Records the baseline test result, then tries up to three templates per finding. A fix is **verified** only if (a) the exploit test passes, (b) no test that passed before now fails, and (c) a re-scan no longer reports it. Then every fix is applied together and verified again. |
| Decide | `policy/microguard.rego`, `policy/engine.py` | OPA if `OPA_URL` is set, else a Python mirror of the same rules (a test checks the two agree). BLOCK if confirmed and risk ≥ 70; REVIEW if unconfirmed or risk ≥ 40; else ALLOW. The PR gets the strictest decision. |
| Record | `compliance/rag.py`, `receipts/signer.py`, `storage/db.py` | Controls are filtered by CWE, then ranked by embedding similarity (pgvector) or keywords. The decision becomes an in-toto Statement v1 in a DSSE envelope, signed with Ed25519 (optionally also with cosign). Each receipt includes the previous receipt's hash, and the log is append-only. |

**Fail-safe:** if any stage raises, the scan ends as REVIEW with the error logged. It can never end as ALLOW because something broke.

## Security design

- **Untrusted code runs only in the sandbox.** Docker mode: `--network none`, non-root user 10001, `--cap-drop ALL`, `no-new-privileges`, memory, CPU and process limits, a time-out, and the repo copied in (not mounted). Local mode is for development only.
- **Webhook authenticity.** HMAC-SHA256 on every webhook; unsigned or wrong → 401.
- **Least privilege on GitHub.** The App asks only for contents (read and write, for fix branches), pull requests (read and write), checks (write) and metadata (read). Installation tokens are short-lived. No merge permission is used.
- **API keys.** Set `MG_API_KEYS` to require `X-API-Key` on every read endpoint. Local scans are restricted to paths under `MG_LOCAL_SCAN_ROOT`.
- **Tamper-evident audit.** Receipts are signed, hash-chained and append-only. The ORM refuses updates and deletes, and on Postgres a trigger enforces the same. `microguard verify-chain` re-checks every signature and link, and a test shows that editing one byte is detected.
- **LLM safety.** The model can only *suggest*; nothing it says is trusted until an exploit test proves it. Output must match a schema, secrets are redacted before sending, and code is fenced as data with an instruction to ignore instructions inside it.

## Privacy

- **Source code stays in the company** by default: the LiteLLM gateway sends it to the company's own model on vLLM. Cloud providers are opt-in in `litellm/config.yaml`.
- **Offline mode** uses no model and no network (`MG_LLM_MODE=offline`, `MG_OFFLINE_FEEDS=1`).
- **Secrets are never stored.** Findings record the file and line, not the value. Fixes move secrets to environment variables.
- **Self-hosted.** Everything (API, database, queue, policy engine, gateway) runs on the customer's own infrastructure via `docker-compose.yml`.

## Scaling

- The API is stateless; run several behind a load balancer.
- Workers scale horizontally on the Redis queue. Each job is independent and only looks at changed files.
- Postgres holds scans and receipts; pgvector holds control embeddings.
- Time per PR in the benchmark: median 3.9 s, max 6.4 s, mostly running tests. Large repos are bounded by their own test suite; the sandbox time-out caps it.

## Data model

- `scans`: id, repo, PR, head SHA, status, decision, full context (JSON).
- `receipts`: id, scan id, previous hash, SHA-256, DSSE envelope. Append-only.
- `control_embeddings` (Postgres only): control id, vector.

## Interfaces

| Interface | Entry point |
|---|---|
| GitHub App webhook | `POST /webhooks/github` |
| REST API | `/v1/scans`, `/v1/findings`, `/v1/decisions/{id}`, `/v1/receipts/...`, `/v1/public-key` |
| Dashboard | `GET /` (built from `dashboard/`) |
| CLI | `microguard scan · verify-receipt · verify-chain · public-key · serve · worker · mcp` |
| MCP | tools `check_change(path, changed_files)` and `merge_policy()` |
