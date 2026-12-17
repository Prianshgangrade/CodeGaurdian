# CodeGuardian AI

Agentic code review, vulnerability scanning and a **Pull Request security gate** on Microsoft Azure.
A GitHub webhook (or `POST /scans`) starts one LangGraph run in the **orchestrator**. Every judgement step is a call to a specialist
agent (`scanner`, `validator`, `report`, `report-validator`, `pr-gate`); agents reach code, scanners and GitHub only through three
**MCP** servers (`repo-mcp`, `analysis-mcp`, `github-mcp`). Azure OpenAI reasons, Azure AI Search grounds (RAG), Cosmos DB remembers,
Blob Storage holds reports.

> **Design principle:** static tools find the evidence, the LLM explains and validates, **code makes the gate decision**
> (`common/gate.py`, no LLM import). The LLM never invents a file path, line number or CVE. Everything fails closed.

## Architecture

```
GitHub ──webhook──► ORCHESTRATOR :8000 (FastAPI + LangGraph, the only external ingress)
 (PR event)           │  prepare_repo → scan (fan-out) → validate_findings → build_report → validate_report
                      │                                   → decide_pr → publish → [human_review] → END
                      │
                      ├─A2A─► scanner-agent :8001 ──MCP──► repo-mcp :8101      (git clone → /work, read files)
                      │         └─ RAG ► AI Search       └► analysis-mcp :8102  (Semgrep Bandit pip-audit Gitleaks Ruff)
                      ├─A2A─► validator-agent :8002 ──MCP──► repo-mcp ; Cosmos feedback ; RAG
                      ├─A2A─► report-agent :8003 ──► Cosmos findings ; Blob (reports)
                      ├─A2A─► report-validator-agent :8004 ──MCP──► repo-mcp ; Azure OpenAI | Foundry agent
                      ├─A2A─► pr-gate-agent :8005 ──MCP──► github-mcp :8103 ──► GitHub (checks, review, comment)
                      └─► Cosmos `runs` (run record, checkpoints, overrides, webhook de-dupe)
repo-mcp (rw) and analysis-mcp (ro) share the /work volume.   Locally the agents run in-process (AGENT_MODE=inprocess).
```

Full detail: [context/01-architecture.md](context/01-architecture.md) (components, decisions D1-D17), [context/02-api-contracts.md](context/02-api-contracts.md),
[context/03-data-models.md](context/03-data-models.md), [context/04-domain-rules.md](context/04-domain-rules.md). Short rationale: [docs/design-note.md](docs/design-note.md).
Walk-through for a demo: [docs/demo-script.md](docs/demo-script.md).

## Setup (local, no containers)

Prerequisites: Python **3.12** (not the machine default 3.14), `git`, Azure CLI, an Azure OpenAI chat + embedding deployment.

```bash
py -3.12 -m venv .venv                       # Windows; elsewhere: python3.12 -m venv .venv
.venv/Scripts/pip install -r requirements.txt   # (.venv/bin/pip on Linux/macOS)
az login                                     # Azure OpenAI is keyless: DefaultAzureCredential uses this login
cp .env.example .env                         # then fill it in (see the configuration table)
```

Minimum `.env` for local mode: `AOAI_ENDPOINT`, `AOAI_API_VERSION`, `CHAT_DEPLOYMENT`, `EMBED_DEPLOYMENT`, `COSMOS_ENDPOINT`
(only checked at startup), and invented local secrets `INTERNAL_API_KEY`, `API_KEY`, `REVIEWER_KEY`, `WEBHOOK_SECRET` (any long random strings).
Your user needs the **Cognitive Services OpenAI User** role on the Azure OpenAI account. Leave `STORE_BACKEND`, `RAG_BACKEND`, `REPORT_BACKEND`
at `local`: run records/findings/feedback live in SQLite under `.work/`, the knowledge base is a JSON vector file, reports are written to
`.work/reports/<scan_id>/report.{html,pdf,json}`. Analysers: `ruff`, `bandit`, `pip-audit`, `semgrep` come from the venv; Gitleaks is a
separate binary (put it on `PATH` or in `.tools/gitleaks/`); a missing analyser is reported as a tool error, never a crash.

### Run it

```bash
bash scripts/run_local.sh              # repo-mcp :8101, analysis-mcp :8102, orchestrator :8000   (add --with-github for github-mcp :8103)
```

(or start each one yourself: `PORT=8101 .venv/Scripts/python -m mcp_servers.repo_mcp.server`, `PORT=8102 ... mcp_servers.analysis_mcp.server`,
`PORT=8000 ... services.orchestrator.main`.) Then, in another terminal:

```bash
curl -s -X POST http://localhost:8000/scans -H "X-API-Key: $API_KEY" -H "Content-Type: application/json" \
     -d '{"repo_url":"https://github.com/<owner>/<repo>","ref":"main"}'          # -> 202 {"scan_id":"...","status":"queued"}
curl -s http://localhost:8000/scans/<scan_id> -H "X-API-Key: $API_KEY"             # status, counts, report_links
```

`run_local.sh` sets `ALLOW_LOCAL_CLONE=true`, so `repo_url` may also be a local path (for example `evaluation/seeded_repo`) for demos.
PR mode needs the GitHub App (`GITHUB_APP_ID`, `GITHUB_INSTALLATION_ID`, `GITHUB_PRIVATE_KEY`) and a reachable `/webhooks/github`.

### Tests and quality gate

```bash
.venv/Scripts/python -m pytest common rag services mcp_servers evaluation tests -q   # no Azure or GitHub needed (fakes only)
bash harness/quality_gate.sh all --quick                                             # ruff + boundaries + features check
python harness/hooks/dispatch.py status                                             # feature progress
```

Tests that need live Azure are marked `azure`; full-system tests are marked `e2e` (both excluded unless selected).

## Web UI and self-hosted VM (D19)

The orchestrator serves a web UI at `http://localhost:8000/` (no build step, plain HTML and JS): paste a GitHub link or **upload a `.zip`**
(for example `evaluation/seeded_repo`), watch scans run, open findings and the HTML / PDF / JSON reports, mark false positives, and see the
**Pull requests** tab with each PR's gate decision and the reviewer override. PRs are scanned automatically when a GitHub App is configured.

- Run it locally: `bash scripts/run_local.sh`, then open `http://localhost:8000/` and enter `API_KEY` from your `.env`.
- Run it on a VM with Docker and **no Azure roles** (local SQLite / vector file / report files in volumes; only Azure OpenAI is called):
  [docs/deploy-vm.md](docs/deploy-vm.md), config template [.env.vm.example](.env.vm.example).
- Real PR gating: [docs/github-app-setup.md](docs/github-app-setup.md). Try the whole PR path with **no GitHub at all**: `python scripts/pr_demo.py`
  (local stand-in for the GitHub API; three PRs and a reviewer override).

- Monitoring dashboards (Prometheus + Grafana, optional): `docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d --build`,
  see [docs/deploy-vm.md](docs/deploy-vm.md) section 7. Dashboards are in `infra/monitoring/grafana/dashboards/`.

- Log analytics (Elasticsearch + Logstash + Kibana + Filebeat, optional): `docker compose -f docker-compose.yml -f docker-compose.elk.yml up -d --build`,
  see [docs/deploy-vm.md](docs/deploy-vm.md) section 8. Needs a VM with 8 GB when it runs next to everything else.

## Containers

`docker compose up -d --build` starts the orchestrator (UI + API on `localhost:8000`), repo-mcp and analysis-mcp; the agents run inside the
orchestrator process. Profiles: `--profile github` adds github-mcp (PR gating), `-f docker-compose.yml -f docker-compose.https.yml` adds Caddy on 80/443, and
`AGENT_MODE=a2a docker compose --profile a2a up --build` adds the five A2A agent services.
Build context is the **repo root** for every image (`docker build -f services/scanner_agent/Dockerfile .`) because images need `common/` and `rag/`.
In containers Azure OpenAI is called with `AOAI_API_KEY` from `.env` (D18); on Azure Container Apps the managed identity is used instead.

## Deploy to Azure

Prerequisites: `az login`, resources from `infra/provision.sh` (resource group, ACR, Container Apps environment, Azure OpenAI, AI Search,
Cosmos, Storage, Key Vault, identity `id-codeguard`) and the Key Vault secrets listed at the top of `infra/deploy.sh`.
Every script takes `--dry-run` (prints the commands, changes nothing) and `--rg <resource-group>`, and is safe to re-run.

```bash
bash infra/provision.sh --dry-run --rg rg-codeguardian-dev     # foundation (+ budget alert); drop --dry-run to run
bash infra/build_push.sh --rg rg-codeguardian-dev              # 9 x `az acr build`, tag = git short sha
bash infra/deploy.sh --rg rg-codeguardian-dev                  # 9 Container Apps; orchestrator external 1-5 replicas, rest internal
bash infra/branch_protection.sh --repo owner/name              # require the `CodeGuardian AI` check on main
bash infra/scan_images.sh                                      # trivy: fail on CRITICAL image vulnerabilities
bash infra/teardown.sh --stop-apps                             # scale to zero;  --delete-rg asks you to type the group name
python harness/verify_azure.py rg openai cosmos storage        # read-only checks of the live resources
```

Then point the GitHub App webhook at `https://<orchestrator-fqdn>/webhooks/github` (secret = `WEBHOOK_SECRET`) and make the `CodeGuardian AI`
check required in branch protection: the merge button, not the bot, enforces the gate.

## Configuration reference

Source of truth: [context/01-architecture.md](context/01-architecture.md) section 4; template: [.env.example](.env.example). Secrets (S) are Key Vault references in Azure.

| Key | Meaning | Default |
|---|---|---|
| `AOAI_ENDPOINT`, `AOAI_API_VERSION` | Azure OpenAI endpoint and API version | - |
| `CHAT_DEPLOYMENT`, `EMBED_DEPLOYMENT` | model deployment names | `chat`, `embed` |
| `SEARCH_ENDPOINT`, `SEARCH_INDEX`, `SEMANTIC_INDEX` | AI Search endpoint and indexes | -, `security-kb`, `findings-semantic` |
| `COSMOS_ENDPOINT`, `COSMOS_DB` | Cosmos endpoint and database | -, `codeguardian` |
| `BLOB_ACCOUNT_URL`, `REPORT_CONTAINER` | report storage | -, `reports` |
| `KEYVAULT_URL` | Key Vault URI | - |
| `INTERNAL_API_KEY` (S) | `X-Internal-Key` on every A2A and MCP call | - |
| `API_KEY` (S), `REVIEWER_KEY` (S) | developer / reviewer `X-API-Key` | - |
| `WEBHOOK_SECRET` (S) | GitHub webhook HMAC secret | - |
| `GITHUB_APP_ID`, `GITHUB_INSTALLATION_ID`, `GITHUB_PRIVATE_KEY` (S) | GitHub App (github-mcp only) | - |
| `GITHUB_READ_TOKEN` (S) | read-only clone token (repo-mcp only) | - |
| `REPO_MCP_URL`, `ANALYSIS_MCP_URL`, `GITHUB_MCP_URL` | MCP endpoints incl. `/mcp` | `http://localhost:8101/mcp` ... `8103` |
| `SCANNER_A2A_URL` ... `PRGATE_A2A_URL` | A2A agent URLs | `http://localhost:8001` ... `8005` |
| `AGENT_MODE` | `inprocess` or `a2a` | `inprocess` |
| `STORE_BACKEND`, `RAG_BACKEND`, `REPORT_BACKEND` | `local`/`cosmos`, `local`/`azure`, `local`/`blob` | `local` |
| `FOUNDRY_PROJECT_ENDPOINT`, `FOUNDRY_AGENT_ID` | Foundry report-validator; empty = direct Azure OpenAI | empty |
| `WORK_DIR` | `/work` root | `./.work` (`/work` in containers) |
| `ALLOWED_GIT_HOSTS`, `ALLOW_LOCAL_CLONE` | clone allow-list; `file://` clones for tests/demos | `github.com`, `false` |
| `UPLOADS_DIR`, `UPLOAD_MAX_MB` | unpacked zip uploads (shared with repo-mcp), max zip size (D19) | `./.work/uploads`, `50` |
| `GITHUB_API_URL` | GitHub REST base URL (GitHub Enterprise, or the offline demo) | `https://api.github.com` |
| `MAX_FILES`, `MAX_TOKENS_PER_FILE`, `MAX_TOOL_CALLS`, `MAX_TOKENS_PER_SCAN`, `MAX_FILE_BYTES` | scan limits | `200`, `6000`, `40`, `400000`, `204800` |
| `SCAN_TIMEOUT_SECONDS`, `PR_TIMEOUT_SECONDS`, `A2A_TIMEOUT_SECONDS`, `A2A_RETRIES` | budgets | `600`, `300`, `120`, `1` |
| `MAX_NEIGHBOURS` | PR neighbour files scanned | `5` |
| `APPLICATIONINSIGHTS_CONNECTION_STRING` | telemetry; empty = no-op | empty |
| `PORT` | listen port of one service | per service |
| `AZ_*`, `CHAT_MODEL*`, `EMBED_MODEL*`, `AZ_BUDGET_*` | resource names for the `infra/` scripts (not read by services) | see `.env.example` |

## Security model in one paragraph

Repository content is untrusted data (never executed, never obeyed). The gate is pure code. Secretless: Azure through managed identity /
`az login`, secrets only as Key Vault references. Least privilege: only github-mcp holds GitHub App credentials, repo-mcp has a read-only token,
only the orchestrator has external ingress. Deny-listed files (`.env*`, `*.pem`, `*.key`, `id_rsa*`, `.git/`) are never listed, read or sent to a
model. Any failure blocks the PR (or fails the run); it never approves.

## Repository layout

```
CLAUDE.md  README.md  docker-compose.yml  .env.example        context/ (specs)  harness/ (features.json, hooks, gates)
common/ rag/ services/{orchestrator,*_agent}/ mcp_servers/{repo_mcp,analysis_mcp,github_mcp}/
evaluation/ (seeded repo, ground truth, PR cases)   infra/ (provision, build, deploy, teardown)   scripts/run_local.sh   docs/   tests/
```
