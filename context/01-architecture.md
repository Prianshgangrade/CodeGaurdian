# 01 — Architecture

Ground truth for components, ports, call graph, env vars and Azure resources. Source: capstone guide §3–4 and the "CodeGuard Architecture" diagram, plus the resolved decisions in §3.

## 1. Components

| Name | Kind | Dir | Port | Ingress (Azure) | Uses |
|---|---|---|---|---|---|
| `orchestrator` | FastAPI + LangGraph | `services/orchestrator` | 8000 | **external** | A2A agents, `repo-mcp`, `github-mcp`, Cosmos (`runs`), Key Vault |
| `scanner-agent` | agent | `services/scanner_agent` | 8001 | internal | Azure OpenAI, RAG, `repo-mcp`, `analysis-mcp` |
| `validator-agent` | agent | `services/validator_agent` | 8002 | internal | Azure OpenAI, RAG, `repo-mcp`, Cosmos (`feedback`) |
| `report-agent` | agent (no LLM) | `services/report_agent` | 8003 | internal | Cosmos (`findings`), Blob |
| `report-validator-agent` | agent | `services/report_validator_agent` | 8004 | internal | `repo-mcp`, Azure OpenAI **or** Foundry Agent Service |
| `pr-gate-agent` | agent (no LLM) | `services/pr_gate_agent` | 8005 | internal | `common/gate.py`, `github-mcp` |
| `repo-mcp` | MCP server | `mcp_servers/repo_mcp` | 8101 | internal | `/work` volume, git (read-only token) |
| `analysis-mcp` | MCP server | `mcp_servers/analysis_mcp` | 8102 | internal | `/work` volume, Semgrep, Bandit, pip-audit, Gitleaks, Ruff |
| `github-mcp` | MCP server | `mcp_servers/github_mcp` | 8103 | internal | GitHub REST API (GitHub App) |
| `rag` | **library**, not a service | `rag/` | – | – | Azure AI Search, Azure OpenAI (embeddings) |
| `common` | library | `common/` | – | – | Pydantic models, config, logging, gate, severity, fingerprint, Azure client factories, memory stores, telemetry |

Everything runs in one Container Apps environment `cae-codeguardian`, image from ACR, one user-assigned managed identity `id-codeguard` shared by all apps. Local: every component runs natively on its port with `.venv`, or via `docker-compose.yml`.

## 2. Call graph (only these edges exist; a new edge = context change first)

```
GitHub ──webhook──► orchestrator ──A2A──► scanner-agent ──MCP──► repo-mcp, analysis-mcp
                        │                 │                 └──► (RAG) Azure AI Search, Azure OpenAI
                        │──A2A──► validator-agent ──MCP──► repo-mcp ; Cosmos feedback ; RAG ; Azure OpenAI
                        │──A2A──► report-agent ──► Cosmos findings (diff vs prior) ; Blob (final only)
                        │──A2A──► report-validator-agent ──MCP──► repo-mcp ; Azure OpenAI | Foundry
                        │──A2A──► pr-gate-agent ──MCP──► github-mcp ──► GitHub REST
                        │──MCP──► repo-mcp.clone_repo (full) | github-mcp.get_pr_files/get_pr_diff/create_check_run (pr)
                        └──► Cosmos runs (run record, LangGraph checkpoints, overrides, webhook dedupe)
repo-mcp & analysis-mcp share the /work volume (repo-mcp writes, analysis-mcp reads).
```

Allowed outbound edges (enforced by review, not by tooling): scanner → {repo-mcp, analysis-mcp, AI Search, AOAI}; validator → {repo-mcp, Cosmos feedback, AI Search, AOAI}; report → {Cosmos findings, Blob}; report-validator → {repo-mcp, AOAI, Foundry}; pr-gate → {github-mcp}; orchestrator → {all agents, repo-mcp, github-mcp, Cosmos runs}. Agents never call each other; only the orchestrator calls agents. MCP servers call nothing but their backing tool/API.

## 3. Resolved design decisions

| # | Question (diagram "Decide before building") | Decision |
|---|---|---|
| D1 | `/work` volume | **One shared volume** mounted at `/work` on `repo-mcp` (rw) and `analysis-mcp` (ro): local `WORK_DIR` folder or docker named volume `work`; Azure Files share mounted in Container Apps. Layout `/work/<scan_id>/`. Both servers reject any path outside `/work/<scan_id>`. |
| D2 | Who owns the PR policy | **One place: `common/gate.py::decide(...)`** (pure). It is executed by `pr-gate-agent` skill `decide_pr`. The orchestrator `decide_pr` node is an A2A call to that skill and never re-implements the rule. If the call fails the orchestrator itself treats the outcome as BLOCK (fail closed, `fail_closed=true`). |
| D3 | Which agents call Azure OpenAI | `scanner`, `validator`, `report-validator` (judgement checks only). `report-agent` and `pr-gate-agent` make **no** LLM calls. Embeddings: RAG and semantic memory. |
| D4 | Reaching the Foundry-hosted report validator | The orchestrator **always** calls `report-validator-agent` over A2A (contract never changes). Inside that service, mechanical checks always run in Python via `repo-mcp`; the LLM judgement check goes to the Foundry agent `report-validator` when `FOUNDRY_AGENT_ID` is set (SDK `azure-ai-projects`, identity `id-codeguard`), else directly to Azure OpenAI. |
| D5 | Foundry ↔ repo-mcp caveat | Foundry Agent Service runs in the cloud and **cannot reach internal-ingress or localhost MCP servers**. So the Foundry agent receives the report plus the evidence snippets in its prompt and does judgement only; existence/line checks stay in our Python. Attaching `repo-mcp` as a Foundry MCP tool is an optional stretch that needs a public, key-protected endpoint — not required. |
| D6 | Service-to-service auth | `X-Internal-Key` (value `INTERNAL_API_KEY`, from Key Vault) on every A2A and MCP call. Plus network: only the orchestrator has external ingress. (Entra tokens are a stretch.) |
| D7 | User-facing auth | `X-API-Key` (`API_KEY`) for developer routes (`/scans`, `/feedback`); `X-API-Key: <REVIEWER_KEY>` also required for `POST /scans/{id}/override` (reviewer routes accept only `REVIEWER_KEY`). `X-User` carries the acting user name for audit. Webhook uses HMAC only. |
| D8 | GitHub integration | **GitHub App** (the Checks API needs App auth; a PAT cannot create check runs). `github-mcp` mints installation tokens from `GITHUB_APP_ID` + `GITHUB_PRIVATE_KEY` + `GITHUB_INSTALLATION_ID`, requesting only the permissions each tool needs (read tools: contents+pull_requests read; write tools: checks+pull_requests write). `repo-mcp` clones with a separate read-only `GITHUB_READ_TOKEN`. |
| D9 | LangGraph checkpointer | A small `CosmosCheckpointSaver` in `common/memory.py` storing checkpoints as docs in the Cosmos `runs` container (`type="checkpoint"`). If the pinned `langgraph` `BaseCheckpointSaver` interface makes this heavy, **stop and propose a context diff** (fallback: SQLite saver on an Azure Files volume) — do not silently deviate. |
| D10 | Report upload timing | `build_report` with `final=false` returns the report JSON only. `final=true` (called by `publish`) renders HTML/PDF/JSON, uploads to Blob and returns links. Section 9 (validation record) is added at `final=true` from the approved validator result — the only part of the report not seen by the validator. |
| D11 | Human override flow | `decide_pr` → BLOCK+overridable → `publish` (PR is blocked on GitHub immediately) → `human_review` (LangGraph interrupt, run status `awaiting_review`) → on `POST /scans/{id}/override` → `publish` again (APPROVE, override recorded) → END. Fail-closed blocks are **not** overridable (human re-run required). |
| D12 | In-process vs A2A | `AGENT_MODE=inprocess` (default until stage `a2a`) imports agent `run()` functions through `services/orchestrator/clients/inprocess.py` (the single allowed cross-service import). `AGENT_MODE=a2a` uses the A2A client. Same inputs/outputs. |
| D18 | Local-dev API-key fallback for Azure OpenAI | Default is keyless (Entra token). If `AOAI_API_KEY` is set (gitignored `.env` only; never in code, images, git or logs; masked like other secrets) `common.azure_clients` uses it for chat and embeddings instead. Not used in Azure deployments, which use the managed identity. Added because the developer account could not be granted the data role. |
| D13 | LLM usage per tool | Temperature 0; structured output with Pydantic models; `AOAI_API_VERSION` from config; deployment names come from `CHAT_DEPLOYMENT` / `EMBED_DEPLOYMENT` (default `chat`/`embed`; this build's live deployments are `gpt-6-luna` and `text-embedding-3-small` on the Foundry/AIServices account `FoundaryPriansh` in resource group `Demo`, northcentralus). |
| D14 | Local mode (default until the missing Azure pieces exist) | Three switches, all default `local`: `STORE_BACKEND=local\|cosmos` (findings/feedback/runs/delivery docs + LangGraph checkpoints: local = SQLite files `WORK_DIR/codeguardian.db` and `WORK_DIR/checkpoints.db`; cosmos = containers of `03` §4), `RAG_BACKEND=local\|azure` (local = JSON vector file `WORK_DIR/rag/<index>.json` with embeddings from the embed deployment, hybrid keyword + cosine; azure = AI Search indexes of `03` §5), `REPORT_BACKEND=local\|blob` (local = `WORK_DIR/reports/<scan_id>/report.{html,pdf,json}`, links are `file:///` URLs; blob = Blob Storage). Same function signatures and JSON contracts either way. The **LLM is always Azure OpenAI** (keyless, `az login`); unit tests use `FakeLLM`. Key Vault, ACR, Container Apps, AI Search and `id-codeguard` are not required locally. |
| D19 | Self-hosted VM mode: web UI, zip uploads, local-only backends | The orchestrator also serves a static web UI (`GET /`, assets `/ui/*`, no key needed, strict CSP, no secrets in it; the user's keys stay in the browser session) that starts scans from a GitHub link or an uploaded `.zip`, lists runs and PR runs, shows findings and reports, records false-positive feedback and the reviewer override. A `.zip` is posted to `POST /uploads` (raw body), extracted safely by the orchestrator (pure Python: no zip-slip, no symlinks, size and file-count limits, junk folders skipped, nothing executed) into `UPLOADS_DIR/<uuid>/`, and scanned through the repo URL `upload://<uuid>`: repo-mcp copies that folder (deny-list applied, no git, no other source path) into `/work/<scan_id>`; its run `repository` is `upload/<name>`. `UPLOADS_DIR` is a volume the orchestrator writes and repo-mcp reads read-only. Reports of the local backend are downloaded through `GET /scans/{id}/report/{html\|pdf\|json}` (served with a sandboxing CSP). On a VM, `docker compose` runs orchestrator + repo-mcp + analysis-mcp (+ `github-mcp` with `--profile github`, + Caddy HTTPS via `docker-compose.https.yml`) with `STORE_BACKEND=RAG_BACKEND=REPORT_BACKEND=local` in Docker volumes; when a switch is explicitly `local`, the Azure-only requirement it replaces (`COSMOS_ENDPOINT`, `SEARCH_ENDPOINT`, `BLOB_ACCOUNT_URL`) is no longer required. Azure OpenAI stays the only cloud call (key per D18). `GITHUB_API_URL` (default `https://api.github.com`) points github-mcp at GitHub Enterprise or at the offline stand-in used by `scripts/pr_demo.py`. Runs left `queued`/`running` by a previous process are marked `failed` at start-up. |
| D20 | Self-hosted monitoring: Prometheus + Grafana + Tempo | Optional compose override `docker-compose.monitoring.yml` adds Prometheus, Grafana, Tempo, cAdvisor and node-exporter (images pinned). The orchestrator exports Prometheus metrics (`common/metrics.py`, series `codeguardian_*`: scans by mode/status, scan duration histogram, findings by severity, gate decisions, model tokens, tool calls, validator candidates/rejected, scans active, HTTP requests/latency by route template) from a **separate internal port** `METRICS_PORT` (default 9100, 0 disables; started only by `python -m services.orchestrator.main`; never published to the host), so the public API of `02` gains no route and `GET /metrics` on :8000 stays 404. Labels never carry scan ids, repositories or paths. It mirrors the OpenTelemetry metrics of `common/telemetry.py`, which stay unchanged (Azure Monitor remains the cloud path). When `OTEL_EXPORTER_OTLP_ENDPOINT` is set (e.g. `http://tempo:4318`), `init_telemetry` exports OpenTelemetry spans over OTLP HTTP to **Tempo** (`scan.run`, `graph.*`, `a2a.*`, `mcp.*`, `llm.*`, HTTP requests excluding `/health`, with W3C `traceparent` propagation across A2A/MCP calls), and `common/logging.py` includes `trace_id` and `span_id` on JSON log lines emitted inside an active span. Grafana provisions Prometheus (`prometheus`), Tempo (`tempo`, with Trace-to-Logs pointing to Elasticsearch), and Elasticsearch (`elasticsearch`, using read-only `codeguardian_reader` and Data Links from `cg.trace_id` to Tempo) plus three dashboards from `infra/monitoring/grafana/dashboards/` (`Overview`, `Infrastructure`, and `Traceability & Logs`), and Prometheus evaluates `infra/monitoring/prometheus/alerts.yml`. Least privilege: Grafana (host port `GRAFANA_PORT` default 3001 → container 3000) and Prometheus (host port `PROMETHEUS_PORT` default 9091 → container 9090) bind to the VM loopback (SSH tunnel) unless `GRAFANA_BIND=0.0.0.0`; Tempo (3200/4317/4318) is internal only; Grafana needs `GRAFANA_ADMIN_PASSWORD` and has no anonymous access; cAdvisor runs privileged (reads the Docker host) but publishes no port. |
| D21 | Self-hosted log analytics: Elastic stack | Optional compose override `docker-compose.elk.yml` adds Elasticsearch, Logstash, Kibana and Filebeat (all 8.19.26) and replaces Azure Log Analytics for logs on a VM (the OpenTelemetry/Azure Monitor path of `common/telemetry.py` stays unchanged and is simply unused there). No service changes: every container keeps printing one JSON line per event to stdout (`common/logging.py`: `log_id` (unique 32-hex id per line), `ts`, `level`, `service`, `message`, `request_id`, `scan_id`, optional `trace_id`/`span_id`, extras; secrets masked before printing). Traceability: every MCP call carries `X-Request-Id` (new if the caller has none) and, when a scan is bound, `X-Scan-Id` (plus W3C `traceparent`); the MCP servers bind both into their log context, echo `X-Request-Id`, and log one line per tool call (`tool`, `status` ok/error, `error_code`, `duration_ms`, `scan_id` from the call's argument, plus `repo`/`pr_number`/`check_run_id` for github-mcp; never file contents, queries or other free text). Logstash drops successful health-check access lines (`GET /health ... 200`; a failing one is kept), reads `level=` from logfmt tools (Grafana, Prometheus, node-exporter) and normalises every level to DEBUG/INFO/WARNING/ERROR/CRITICAL/UNKNOWN, and tags each line `cg.kind` = `tool_call` \| `scan` \| `access` \| `app` \| `infra`. Logstash stores each line with `_id` = `log_id` (plain text lines: a hash of file path and offset), so a line re-delivered by Filebeat overwrites itself instead of duplicating. Filebeat reads Docker's container log files (read-only `/var/lib/docker/containers`, plus the read-only Docker socket for container names; it runs as root for that) and ships to Logstash (beats, :5044), which parses the JSON, takes `@timestamp` from `ts`, writes the searchable fields under `cg.*` (`level`, `service`, `scan_id`, `request_id`, `trace_id`, `span_id`, `error_type`, `message`, `exc`), masks token-shaped strings in the raw line again, and writes daily indices `codeguardian-logs-YYYY.MM.dd` to Elasticsearch. Mappings are explicit (`dynamic: false`) so an odd extra field can never reject a line; an ILM policy deletes indices after `ELK_RETENTION_DAYS` (14). Two one-shot jobs prepare the stack: `es-setup` (policy, template, write-only `codeguardian_writer` for Logstash, read-only `codeguardian_reader` for Grafana, `kibana_system` password) and `kibana-setup` (imports the data view, saved searches, visualizations and the dashboards `CodeGuardian - Logs` and `CodeGuardian - Traceability` from `infra/elk/kibana/codeguardian.ndjson`). Security: Elasticsearch security on (users `elastic`, `kibana_system`, `codeguardian_writer`, `codeguardian_reader`; plain http, internal network only); Elasticsearch, Logstash and Filebeat publish no port; Kibana (5601) binds to the VM loopback unless `KIBANA_BIND=0.0.0.0`. Heaps are capped (ES 512m, Logstash 256m): about 2.5 to 3 GB for the stack, so use a VM with 8 GB when it runs next to the scan stack and D20. |
| D15 | MCP SDK version | `mcp>=1.2,<2` (the 2.x line renamed `FastMCP` to `MCPServer`). Servers use `mcp.server.fastmcp.FastMCP` with `stateless_http=True`, streamable HTTP at `/mcp`. |
| D16 | Tool access from agents | Agents call MCP tools through `common/mcp_client.ToolClient` (`call(tool, **args) -> dict`): `HttpToolClient` (real MCP over streamable HTTP) or `LocalToolClient` (in-process handlers, used in tests and in `AGENT_MODE=inprocess` unit runs). MCP server tool logic lives in plain functions (`tools.py`) so the same code serves both. |
| D17 | Agent LLM calls | Agents call the model through `common/llm.LLM` (`structured(system, user, schema) -> (obj, usage)`); `AzureLLM` wraps LangChain `AzureChatOpenAI.with_structured_output`; `FakeLLM` for tests. Scanner uses RAG context pre-fetched per file rather than a free-form tool-calling loop; the LangChain tool wrappers (read-only allow-list) are still built and tested (SCN-002). |

## 4. Environment variables

Source of truth for `.env.example` (committed, no values) and Container Apps env. `S` = secret → Key Vault in Azure.

| Key | Meaning | Default |
|---|---|---|
| `AOAI_ENDPOINT`, `AOAI_API_VERSION` | Azure OpenAI endpoint + API version | – |
| `CHAT_DEPLOYMENT`, `EMBED_DEPLOYMENT` | deployment names | `chat`, `embed` |
| `SEARCH_ENDPOINT`, `SEARCH_INDEX`, `SEMANTIC_INDEX` | AI Search endpoint, knowledge index, semantic-memory index | –, `security-kb`, `findings-semantic` |
| `COSMOS_ENDPOINT`, `COSMOS_DB` | Cosmos endpoint + database | –, `codeguardian` |
| `BLOB_ACCOUNT_URL`, `REPORT_CONTAINER` | Storage account URL + container | –, `reports` |
| `KEYVAULT_URL` | Key Vault URI | – |
| `WEBHOOK_SECRET` (S) | GitHub webhook HMAC secret | – |
| `GITHUB_APP_ID`, `GITHUB_INSTALLATION_ID`, `GITHUB_PRIVATE_KEY` (S) | GitHub App credentials (github-mcp only) | – |
| `GITHUB_READ_TOKEN` (S) | read-only token for cloning (repo-mcp only) | – |
| `INTERNAL_API_KEY` (S), `API_KEY` (S), `REVIEWER_KEY` (S) | inter-service, developer, reviewer keys | – |
| `REPO_MCP_URL`, `ANALYSIS_MCP_URL`, `GITHUB_MCP_URL` | MCP endpoints incl. `/mcp` | `http://localhost:8101/mcp`, `…8102/mcp`, `…8103/mcp` |
| `SCANNER_A2A_URL`, `VALIDATOR_A2A_URL`, `REPORT_A2A_URL`, `REPORT_VALIDATOR_A2A_URL`, `PRGATE_A2A_URL` | A2A base URLs | `http://localhost:8001` … `8005` |
| `AGENT_MODE` | `inprocess` or `a2a` | `inprocess` |
| `FOUNDRY_PROJECT_ENDPOINT`, `FOUNDRY_AGENT_ID` | Foundry project + agent; empty ⇒ direct Azure OpenAI | empty |
| `WORK_DIR` | `/work` root | `./.work` locally, `/work` in containers |
| `ALLOWED_GIT_HOSTS`, `ALLOW_LOCAL_CLONE` | clone allow-list; `file://` clones only in tests | `github.com`, `false` |
| `MAX_FILES`, `MAX_TOKENS_PER_FILE`, `MAX_TOOL_CALLS`, `MAX_TOKENS_PER_SCAN`, `MAX_FILE_BYTES` | scan limits | `200`, `6000`, `40`, `400000`, `204800` |
| `SCAN_TIMEOUT_SECONDS`, `PR_TIMEOUT_SECONDS`, `A2A_TIMEOUT_SECONDS`, `A2A_RETRIES` | budgets | `600`, `300`, `120`, `1` |
| `MAX_NEIGHBOURS` | PR neighbour files scanned | `5` |
| `APPLICATIONINSIGHTS_CONNECTION_STRING` | telemetry; empty ⇒ no-op | empty |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | OTLP HTTP base URL for self-hosted tracing (e.g. `http://tempo:4318`); empty ⇒ no-op (D20) | empty |
| `PORT` | listen port of the service | per §1 |
| `STORE_BACKEND`, `RAG_BACKEND`, `REPORT_BACKEND` | local-mode switches (D14) | `local`, `local`, `local` |
| `UPLOADS_DIR`, `UPLOAD_MAX_MB` | where unpacked zip uploads live (shared orchestrator/repo-mcp, D19); max zip size | `./.work/uploads`, `50` |
| `PUBLIC_URL` | externally reachable base URL; with the local report backend, PR comments link to `<PUBLIC_URL>/#scan=<id>` (UI) instead of a `file://` path (D19) | empty |
| `GITHUB_API_URL` | GitHub REST base URL for github-mcp (D19) | `https://api.github.com` |
| `METRICS_PORT` | Prometheus scrape port of the orchestrator, internal to the compose network, never published; 0 disables (D20) | `9100` |
| `GRAFANA_ADMIN_PASSWORD`, `GRAFANA_BIND`, `GRAFANA_PORT`, `PROMETHEUS_PORT` | only read by `docker-compose.monitoring.yml` (D20): Grafana admin password (required), interface Grafana binds to, host ports for Grafana and Prometheus | none, `127.0.0.1`, `3001`, `9091` |
| `ELASTIC_PASSWORD`, `ELK_SERVICE_PASSWORD`, `KIBANA_BIND`, `ELK_RETENTION_DAYS` | only read by `docker-compose.elk.yml` (D21): password of the Elastic superuser (Kibana login; required), password of the service users `kibana_system` and `codeguardian_writer` (required), interface Kibana binds to, days to keep log indices | none, none, `127.0.0.1`, `14` |
| Azure names (provisioning only, not read by services): `AZ_SUBSCRIPTION`, `AZ_LOCATION`, `AZ_RESOURCE_GROUP`, `AZ_ACR_NAME`, `AZ_LAW_NAME`, `AZ_CAE_NAME`, `AZ_AOAI_NAME`, `AZ_SEARCH_NAME`, `AZ_COSMOS_NAME`, `AZ_STORAGE_NAME`, `AZ_KEYVAULT_NAME`, `AZ_IDENTITY_NAME`, `CHAT_MODEL`, `CHAT_MODEL_VERSION`, `CHAT_SKU`, `CHAT_CAPACITY`, `EMBED_MODEL`, `EMBED_MODEL_VERSION`, `EMBED_SKU`, `EMBED_CAPACITY`, `AZ_BUDGET_AMOUNT`, `AZ_BUDGET_EMAIL` | resource names, model deployments and budget settings (spec uses a random suffix; record the chosen names here in `.env`) | `AZ_LOCATION=centralindia`, `AZ_RESOURCE_GROUP=rg-codeguardian-dev` |

Config loader (`common/config.py`): reads env (and `.env` locally), fails fast naming every missing **required** key for the calling service, never has default values for secrets.

## 5. Azure resources and roles (Phase 1)

Resource group `rg-codeguardian-dev` (centralindia): ACR (Basic), Log Analytics `law-codeguardian`, Container Apps env `cae-codeguardian`, Azure OpenAI (deployments `chat`, `embed`), AI Search (basic), Cosmos DB (NoSQL, database `codeguardian`), Storage (Standard_LRS; container `reports`; Azure Files share `work`), Key Vault, user-assigned identity `id-codeguard`.

Roles for `id-codeguard` (and for the developer's own user when running locally): Cognitive Services OpenAI User, Search Index Data Contributor (+ Search Service Contributor to create indexes), Cosmos DB Built-in Data Contributor (data-plane, via `az cosmosdb sql role assignment`), Storage Blob Data Contributor, Key Vault Secrets User, AcrPull. Cosmos and Search key auth is not used.

## 6. Deployment topology

- `orchestrator`: external ingress, 1–5 replicas (HTTP concurrency rule). Public paths: `/webhooks/github`, `/scans*`, `/feedback`, `/health`.
- All other apps: internal ingress, `min-replicas 1`. Reach each other at `http://<app-name>` inside the environment.
- `repo-mcp`/`analysis-mcp`: Azure Files share `work` mounted at `/work`.
- Images: `<acr>.azurecr.io/<service>:<git-short-sha>`, built with `az acr build`. Dockerfile pattern: python slim, non-root user, pinned requirements, `HEALTHCHECK` on `/health`, no secrets. `analysis-mcp` image also contains semgrep, bandit, pip-audit, gitleaks, ruff.
- One script `infra/deploy.sh` (idempotent, takes the resource-group name) deploys everything; `infra/provision.sh` creates the Phase 1 resources.
