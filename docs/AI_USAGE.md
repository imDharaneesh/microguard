# Disclosure: AI tools and open-source software

## AI tools used to build this project

- **Claude (Anthropic)** helped write code, tests, documentation and the benchmark generator. The team reviewed, ran and is responsible for everything in this repository. Every behaviour described in the docs is covered by a test or the benchmark, which the team ran.

## AI inside the product

- **Optional LLM reviewer** in the Detect stage, reached only through a self-hosted **LiteLLM** gateway (`litellm/config.yaml`).
  - Default model: **Qwen2.5-Coder** served by **vLLM** on the company's own hardware.
  - Opt-in: Claude, Gemini or OpenAI models, by un-commenting lines in the gateway config.
  - Optional embeddings for ranking compliance controls.
- **How its output is controlled:** temperature 0; replies must match a strict JSON schema (pydantic) or are discarded; findings below 0.6 confidence are dropped; secrets are redacted before sending; code is passed as data with an instruction to ignore instructions inside it. Most importantly, **an LLM finding never blocks anything on its own**: it must be proven by an exploit test, or it goes to human review.
- **Offline mode** (`MG_LLM_MODE=offline`, the default) uses no model. All benchmark numbers were produced in offline mode.

## Open-source software

| Component | Use | Licence |
|---|---|---|
| Semgrep | static analysis with our own rules | LGPL-2.1 |
| Gitleaks (optional) | secret scanning | MIT |
| pip-audit | Python dependency CVEs | Apache-2.0 |
| pytest | runs exploit and regression tests | MIT |
| Open Policy Agent | merge policy in Rego | Apache-2.0 |
| in-toto attestation format, DSSE | receipt format | Apache-2.0 |
| Sigstore cosign (optional) | extra signature on receipts | Apache-2.0 |
| cryptography | Ed25519 signing | Apache-2.0 / BSD |
| FastAPI, Uvicorn, Pydantic | API | MIT / BSD |
| SQLAlchemy, PostgreSQL, pgvector | storage, vector search | MIT / PostgreSQL |
| Redis, RQ | job queue | BSD |
| PyJWT, HTTPX, PyYAML | GitHub App auth, HTTP, config | MIT |
| MCP Python SDK | agent tool server | MIT |
| LiteLLM | model gateway | MIT |
| vLLM, Qwen2.5-Coder | self-hosted model serving and model | Apache-2.0 |
| React, Vite, Tailwind CSS | dashboard | MIT |
| Flask | demo app and benchmark apps | BSD |

## Data sources

- **CISA KEV** catalogue and **FIRST EPSS** scores, fetched and cached (or skipped in offline mode).
- Compliance controls in `microguard/compliance/controls.json`: OWASP Top 10:2025, OWASP ASVS chapter names, NIST SSDF (SP 800-218) practice IDs, and ISO/IEC 27001:2022 Annex A control numbers with short summaries written by the team (the standard's text is copyrighted and is not included).
