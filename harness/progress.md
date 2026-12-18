# Harness Progress — Session Handoff

Read this first in every session; update it last. Source of truth for *what is done* is `harness/features.json`
(machine-checked). This file carries the human-readable handoff: what is active, what is stuck, what is next.

<!-- AUTO:BEGIN (maintained by `python harness/hooks/dispatch.py sync-progress`; do not edit by hand) -->
**Passing features: 141 / 167**  (synced 2026-12-15 06:07Z)

| Service | Passing | Total |
|---|---|---|
| infra | 1 | 8 |
| common | 8 | 8 |
| repo-mcp | 8 | 8 |
| analysis-mcp | 8 | 8 |
| github-mcp | 6 | 6 |
| rag | 3 | 7 |
| scanner | 9 | 9 |
| validator | 7 | 7 |
| report-validator | 8 | 8 |
| report | 6 | 7 |
| memory | 6 | 6 |
| orchestrator | 15 | 15 |
| a2a | 9 | 10 |
| pr-gate | 8 | 8 |
| webhook | 8 | 8 |
| foundry | 2 | 4 |
| maf | 4 | 4 |
| sec | 6 | 6 |
| obs | 3 | 3 |
| eval | 6 | 6 |
| deploy | 7 | 11 |
| e2e | 3 | 10 |

**Next unpassed feature:** `E2E-001` (e2e) - Full scan of the seeded repo on the deployed system via POST /scans: status completed, HTML+PDF+JSON links resolve, report validated (live Azure).

`python -m pytest tests/e2e -q -k E2E_001`
<!-- AUTO:END -->

## Active service
**Service:** `e2e` prep (local build-out complete; remaining items need live Azure)
Local-first build while Azure pieces are missing (D14). Resource names go in `.env` (copy `.env.example`); never commit it.

## Done this session
- Harness created: `CLAUDE.md`, `context/01-04`, `harness/` (features, hooks, quality gate, verify_azure), `.claude/settings.json`.
- INF-008: `infra/provision.sh` (+ `--dry-run`) written; the human is creating the Azure resources by hand instead of running it (INF-001..007 stay open until `verify_azure.py` passes).
- `common` complete: COM-001..008 pass (models, config, logging, azure_clients, severity, fingerprint, skeleton, pre-commit). 68 unit tests.
- Root `.venv` (Python 3.12.10) created and `requirements.txt` installed.

- repo-mcp, analysis-mcp, github-mcp, rag (local), scanner, validator, report-validator, report, memory (local), pr-gate, orchestrator (graph + REST + webhook), evaluation assets built; 98/167 features pass. 185 unit tests pass.
- Passing with fakes only (NOT flipped, description says live): RAG-003/004/005/007, RPT-006 (blob). Untested live: SCN-009, VAL-007, EVL-004..006, ORC-011/013, MEM-001/006/007, FND-001/004.

- a2a (A2A-001..009), sec (001,003,004,005,006), obs, deploy static (DEP-001,003,004,005,006,009,010), README/docs, `scripts/run_local.sh` built. 231 unit tests pass.
- Not run: A2A-010 (needs compose + live Azure), DEP-002/011 (docker build / trivy), SEC-002 (live). DEP-002 `test_cmd` builds with context `mcp_servers/analysis_mcp` but the Dockerfile needs repo-root context -> human to adjust the test_cmd (features.json is human-owned).
- Local mode still requires COSMOS_ENDPOINT/API_KEY/REVIEWER_KEY/WEBHOOK_SECRET/INTERNAL_API_KEY in `.env` for `load_config("orchestrator")`.

- Cosmos live: `CosmosDocStore`, `CosmosCheckpointSaver`, `infra/init_cosmos.py`, run records verified against `prianshcosmos` (MEM-001/007, ORC-011). MAF track done (agent-framework 1.27.0, orchestrations 1.4.2). Eval runners + `infra/foundry_setup.py` ready (azure-ai-projects 2.12; agents addressed by name, so `FOUNDRY_AGENT_ID=report-validator`); not run live. 131/167 pass.
- **Self-hosted VM mode, web UI, uploads, offline PR demo (D19, 2026-12-15):** orchestrator serves a static UI (`services/orchestrator/static/`), `POST /uploads` (zip -> `upload://<uuid>`, safe extraction in `services/orchestrator/uploads.py`), `GET /scans` (list), `GET /scans/{id}/report/{fmt}`; repo-mcp copies `upload://` folders; `recover_interrupted()` fails stale runs at start-up; `PUBLIC_URL` makes PR comments link to the UI; `GITHUB_API_URL` setting; config requirements relax when a backend switch is explicitly `local`. Docker: compose has `uploads` volume, profiles `github` and `https` (Caddy), orchestrator image creates `/state` and `/uploads`; **found and fixed: no image's requirements.txt had opentelemetry** (containers would have crashed on import). Docs: `docs/deploy-vm.md`, `docs/github-app-setup.md`, `.env.vm.example`. Verified live on the native stack: zip upload -> scan -> report (238 s, 33 findings), `scripts/pr_demo.py` (3 PRs through the real webhook/github-mcp/repo-mcp/agents/gate against a local GitHub stand-in: BLOCK / APPROVE / APPROVE_WITH_WARNINGS all correct, signature + duplicate-delivery checks, reviewer override flips the check to success), UI exercised in jsdom (`tests/ui/ui_smoke.mjs`, incl. an XSS probe). NOT verified: `docker build` of any image (no working Docker engine here), a real GitHub App, HTTPS/Caddy.
- **Monitoring stack (D20, 2026-12-16):** `common/metrics.py` (Prometheus registry, `codeguardian_*`), wired in `services/orchestrator/{service,app,main}.py` (scan counters/histograms in `_finalize`, crash counter + active gauge in `_run`, HTTP middleware by route template); scrape port `METRICS_PORT` (9100, internal, started only from `main.py`'s `__main__`). `docker-compose.monitoring.yml` (Prometheus v3.17.0, Grafana 13.3.3, cAdvisor v0.61.1 from ghcr.io, node-exporter v1.12.1; tags checked against the registries) + `infra/monitoring/{prometheus,grafana}/` (scrape config, 6 alert rules, provisioned datasource, two dashboards generated to JSON: Overview mirrors the five `infra/workbook.json` tiles, Infrastructure = containers + host). Grafana/Prometheus bind to loopback by default (CLAUDE.md: only the orchestrator has external ingress); `GRAFANA_BIND=0.0.0.0` opts out. New dependency `prometheus-client` (root + orchestrator requirements). Tests: `tests/obs/test_monitoring.py` (MON_001..003, no Docker needed; includes a check that every `codeguardian_*` series a dashboard or alert queries is really exported). NOT verified: that the four images start on a Docker host, that Grafana loads the dashboards, that cAdvisor sees the containers on the VM's Docker version (first real run is on the VM). Added context D20 + two env rows (approved by the request for this feature).
- **Log analytics, ELK (D21, 2026-12-17):** `docker-compose.elk.yml` (Elasticsearch, Logstash, Kibana, Filebeat 8.19.26 + two one-shot jobs `es-setup`, `kibana-setup`) and `infra/elk/` (Filebeat config, Logstash pipeline `logstash.conf`, ES index template / ILM policy / write-only role, Kibana saved objects `codeguardian.ndjson` generated to JSON: data view, 3 searches, 5 visualizations, dashboard "CodeGuardian - Logs"). No service code changed: Filebeat reads Docker's container log files, Logstash parses the existing JSON lines (`common/logging.py` fields) into `cg.*`, indices `codeguardian-logs-YYYY.MM.dd` with 14-day ILM. Security: ES security on, Logstash uses a write-only user, Kibana on loopback, nothing else published; Filebeat is the one root container and mounts the Docker socket read-only. Context D21 + env row added (approved by the request). `.gitattributes` forces LF for `*.sh` and `infra/elk/**` (they run in Linux containers). Tests: `tests/obs/test_elk.py` (ELK_001..004: compose wiring, filebeat/pipeline/template/role consistency, the pipeline field names against a line from the real JsonFormatter, token-masking regexes applied in Python, saved-object references and mapped fields). NOT verified: that any of the four images start, that Logstash accepts `logstash.conf` (run `logstash -t`, command in docs/deploy-vm.md section 8), that Filebeat sees the Docker metadata, that Kibana imports the hand-generated saved objects and renders the five aggregation-based visualizations (the first real run is on the VM). Image tags: the four 8.19.26 releases exist as git tags of elastic/{elasticsearch,kibana,logstash,beats}; docker.elastic.co needs a token so the image tags could not be checked there. Memory: about 2.5 to 3 GB for the stack; the VM RAM was not stated.
- **ELK first run on the VM (2026-12-17):** all containers start; two bugs found and fixed there (Logstash writer role needed the `monitor` cluster privilege for its startup health check `GET /` -> 403 crash loop; Kibana 8.19 rejects visualization attribute `uiState`, the name is `uiStateJSON`). After the fixes: `es-setup` ok, Logstash `Pipeline started`, `kibana-setup` imported all 10 saved objects (`success: true`), index `codeguardian-logs-2026.12.17` green with 2998 documents. Still not seen: the dashboard rendering in a browser, the `cg.*` fields in the stored documents, the scan trail by `scan_id` (user to confirm). Regression test added for the attribute name (`test_ELK_004_visualizations_use_the_attribute_names_kibana_8_accepts`) and the role privilege.
- **Traceability + log id (D21 follow-up, 2026-12-17):** `common/logging.py` adds `log_id` (uuid4 hex) to every JSON line; `common/mcp_client.py` `HttpToolClient.call` now sends `X-Request-Id` (generated per call if none is bound) and `X-Scan-Id` (read from the calling thread's context, then passed into the async call); `common/mcp_server.py` has `_CorrelationMiddleware` (binds and echoes the ids, ignores anything that is not a short plain token, outermost so it also covers a 401) and `@logged_tool(service, fields)` (one line per call: tool, status, error_code, duration_ms, scan_id from the argument; applied under `@mcp.tool()` on all 16 tools of the three MCP servers). Logstash: `cg.log_id`/`tool`/`status`/`duration_ms`/`error_code` mapped; ES `_id` = log_id, plain lines get a fingerprint of file path + offset, last resort a uuid; Kibana gets the saved search "MCP tool calls" and a dashboard panel. Context: D21 text and the `X-Scan-Id` header in `02` (approved by the request). Tests: `tests/obs/test_traceability.py` (TRC_001..004, uses a real MCP server over HTTP and captures its log lines). Known limits: scan threads that do not inherit the context (worker pools) send no `X-Scan-Id`, but the MCP side still logs the `scan_id` argument; the orchestrator itself does not log a line per MCP call (the MCP side does). NOT verified: the Logstash `uuid` and `fingerprint` filters and `document_id` on the real 8.19 image, `[log][offset]` being present in Filebeat's events (if it is not, plain lines fall back to a random uuid and could duplicate on re-delivery).
- **ELK noise cleanup (2026-12-17, after the first look at the all-services view):** Logstash now (1) reads `level=` from logfmt lines (node-exporter's `level=ERROR` was shown as UNKNOWN and so missed the Errors search - a bug of mine) and normalises warn/fatal/trace, (2) drops successful `GET /health ... 200` access lines (most of the first 1,374 documents), (3) adds `cg.kind` (tool_call | scan | access | app | infra; mapped keyword; shown in the "Latest logs" search). Tests `tests/obs/test_elk_pipeline_rules.py` (ELK_005..007) read the regexes out of `logstash.conf` and run them on real lines from the screenshot. NOT verified on the real Logstash 8.19: the grok array form, the gsub triple, the conditional regexes (a syntax error would show as a crash loop of the logstash container; `logstash -f ... -t` checks it). Existing indices keep the old mapping: add `cg.kind` with a PUT _mapping (command in the chat) or wait for tomorrow's index.
- **Grafana Traceability & Logs (D20 + D21 integration, 2026-12-18):** Added **Grafana Tempo** (`grafana/tempo:2.10.11`, internal OTLP HTTP `:4318`, query API `:3200`) to `docker-compose.monitoring.yml` (`infra/monitoring/tempo/tempo.yml`). `common/telemetry.py` `init_telemetry` now configures OTLP HTTP tracing when `OTEL_EXPORTER_OTLP_ENDPOINT` is set (preserving Azure Monitor when `APPLICATIONINSIGHTS_CONNECTION_STRING` is set, and remaining no-op when neither is set). Added OpenTelemetry spans + W3C `traceparent` propagation across `common/http.py` (skipping `/health`), `services/orchestrator/{service,graph}.py` (`scan.run`, `graph.*`), `services/orchestrator/clients/{a2a,inprocess}.py`, `common/a2a_common.py`, `common/mcp_client.py`, `common/mcp_server.py`, `common/llm.py`, and `contextvars` propagation into `services/validator_agent/agent.py`'s thread pool. `common/logging.py` now injects `trace_id` and `span_id` on JSON log lines inside active spans; Logstash + ES index template map `cg.trace_id`/`cg.span_id`; `es-setup` creates read-only `codeguardian_reader` (`infra/elk/elasticsearch/role-reader.json`) for Grafana. Provisioned Grafana datasources `tempo` (with `tracesToLogsV2` -> `elasticsearch`) and `elasticsearch` (with `dataLinks` -> `tempo`), plus the third dashboard `CodeGuardian - Traceability & Logs` (`infra/monitoring/grafana/dashboards/codeguardian-traceability.json`). Added `opentelemetry-exporter-otlp-proto-http==1.45.3` to root and all 9 image `requirements.txt` files. Updated `docs/deploy-vm.md` with Ubuntu Docker install, `git clone`, `scp .env`, and Grafana Tempo/ES setup. Host ports for Grafana (`GRAFANA_PORT` default `3001`) and Prometheus (`PROMETHEUS_PORT` default `9091`) avoid colliding with `3000`/`9090` on shared VMs. Added `CodeGuardian - Traceability` as a second Kibana dashboard in `infra/elk/kibana/codeguardian.ndjson` (MCP tool calls, failed calls, log kinds, scan table, tool duration p95/max table, Auth & HTTP 4xx/5xx errors, and traced events). Added `alertmanager` (`prom/alertmanager:v0.35.1`) with Slack delivery via `SLACK_WEBHOOK_URL` (safe no-op when unset), Tempo `metrics_generator` (`span-metrics` + `service-graphs` remote-written to Prometheus with exemplars), Grafana `nodeGraph` service map + Span RED panels, and Logstash `cg.http_status` extraction. NOT verified on a live Docker host yet (first live run is on the VM).
- **Proposed new feature ids for the human to add to `features.json` (I may not edit it):** UI-001 zip extraction rejects zip-slip/symlinks/bombs (`-k UI_002`); UI-002 `POST /uploads` + upload scan (`-k "UI_003 or UI_004"`); UI-003 run list + report download (`-k "UI_005 or UI_006"`); UI-004 static UI served with strict CSP and no inline script/innerHTML (`-k UI_007`); UI-005 restart recovery (`-k UI_008`); UI-006 PR comment links (`-k UI_009`), all in `services/orchestrator/tests/test_ui_uploads.py`; VM-001..003 and MON-001..003 (monitoring: metrics module, orchestrator wiring, compose/dashboard wiring; tests exist in `tests/obs/test_monitoring.py`) static compose/image/env checks (`python -m pytest tests/e2e -q -k VM_00`); REP upload scheme test is `mcp_servers/repo_mcp/tests/test_repo_mcp.py::test_REP_002_upload_scheme_*`; config switch test `common/tests/test_config.py::test_COM_003_local_backend_*`.
- Fakes only, not flipped: MEM-006, MEM-008 (description says live). Offline-only until chat works: EVL-004..006, SCN-009, VAL-007, FND-001/004.
- WARNING: `pip install agent-framework` upgrades `mcp` to 2.x and breaks the pin; reinstall `mcp==1.30.0` after any install.

- **First live full scan done (2026-12-14):** seeded repo, local mode, live gpt-6-luna via AOAI_API_KEY fallback (D18, `docs/decision-aoai-api-key-fallback.md`): status completed in 246 s, report.{html,pdf,json} under `.work/reports/<scan_id>/`, report validity 1.0, recall 0.78, vulnerability recall 1.0, precision 0.48 (target 0.80 -> EVL-006 NOT met; needs prompt/filter tuning). Misses: 2 bugs + 4 smells. Fixes made on the way: validator concurrency (`VALIDATOR_WORKERS`), AzureLLM temperature-retry race, validator prompt (bare imports not vulnerabilities), orchestrator failure reason `report_validation_failed`.
- Known gap: `retry_defects` is passed to the report agent but unused, so report retries for JUDGEMENT_* defects cannot change the outcome.

- **Precision tuning (2026-12-14):** run 1 recall 0.78 / precision 0.48 -> run 5 (scan 7b06c98f, PROMPT_VERSION=v2) recall 0.85, vuln recall 1.0, precision 0.63, validity 1.0, 332 s. EVL-006 still NOT met (precision < 0.80); ~half the remaining FPs are legit issues missing from ground_truth.csv. Changes: scanner v2 prompt rule 7, validator prompt (style/imports), `_cap_escalation` (+1 level max), specific static fix text (analysis-mcp base.py), pip-audit `_shorten`. Run with `PROMPT_VERSION=v2 VALIDATOR_WORKERS=8 SCAN_TIMEOUT_SECONDS=1200 bash scripts/run_local.sh`.
- `docs/presentation-guide.md` written (pitch, architecture, pipeline, security, demo script, limits, Q&A).

- **RAG ingested (2026-12-14):** `python -m rag.ingest` -> `.work/rag/security-kb.json` (95 chunks, 1536-d). Runs 1-5 had NO RAG (citations 0). Run 6 (scan a0166c4f, v2 + RAG): recall 0.70, vuln recall 1.0, precision 0.72, validity 1.0, 39/39 findings cited, 303 s. EVL-006 still not met (recall < 0.80 and precision < 0.80 in the same run).

- **Tuning rounds 7-9 (2026-12-14, RAG on, v2):** run 7 recall 0.81/prec 0.73; run 8 (+checklist, reverted) 0.81/0.68; run 9 (scan a253c7fd) recall 0.93, vuln recall 1.0, precision 0.78, F1 0.85, 253 s. Changes kept: prompt allows concrete design smells; Bandit B401-B415 import-only findings get no CWE (no critical floor) and are rejected deterministically by the validator (`_is_import_only`); scanner merge dedupes same-line same-kind findings without CWE. EVL-006 not flipped: needs the formal live test to pass in one run (run-to-run noise ~0.1).

## Blockers
- **Live LLM:** Entra role still missing (user is not an Owner), but chat/embeddings work through the D18 `AOAI_API_KEY` fallback. Live features now passing: SCN-009, VAL-007, EVL-004, EVL-005, SEC-002 (new `tests/security/test_sec002_live.py`), ORC-013 (new `services/orchestrator/tests/test_orc013_live.py`), MEM-006 (new live-embeddings test). EVL-006 first failed honestly (precision 0.692), then PASSED after tuning round 4 in three formal runs (recall 0.96/0.89/0.93, vuln 1.0, precision 0.88/0.84/0.93, validity 1.0) - see presentation-guide section 7. E2E-008 passes (sample reports in `evaluation/reports/`, regenerated after masking LLM-found secrets). Remaining: INF-*, RAG-003/004/005/007, RPT-006, FND-001/004, A2A-010, DEP-002/007/008/011 and E2E-001..008 need Azure resources/roles.
- INF-001..007 waiting on the human creating Azure resources + filling `.env` (names/endpoints). Everything not marked "(live Azure)" can proceed meanwhile (repo-mcp, analysis-mcp, github-mcp...).

## Azure state (read-only check 2026-12-14, RG `Demo`, northcentralus)
- EXIST: Foundry/AIServices `FoundaryPriansh` (+ project `Demo-proj`) with deployments `gpt-6-luna` (2026-09-22, GlobalStandard) and `text-embedding-3-small` (1); Cosmos `prianshcosmos` (serverless, no database yet); storage `blobpriansh` (Premium_LRS, no containers yet). verify_azure passes: rg, openai, cosmos, storage.
- BLOCKED: chat-call -> user lacks role "Cognitive Services OpenAI User" on FoundaryPriansh (human to assign).
- MISSING: AI Search, Key Vault, Container Registry, Container Apps env + Log Analytics for it, identity `id-codeguard`, Cosmos db `codeguardian`, blob container `reports`, Cosmos/Storage data roles for the user.
- `gpt-6-luna` may be a reasoning model: if chat-call rejects `temperature`, make `common.azure_clients.chat_model` temperature conditional.

## Open questions for the human
- Azure region/names and which GitHub repo + GitHub App will be used for the PR gate (needed before INF-001 and WHK/E2E features).
- Foundry project: create one (Phase 11) or reuse an existing one?

## Decisions log
- Resolved the four diagram open points + auth/checkpoint/Foundry caveats in `context/01-architecture.md` §3 (D1–D13).
- Python 3.12 venv, not the machine-default 3.14.

## Gotchas
- Always run tests with the venv first on PATH: `export PATH="$PWD/.venv/Scripts:$PATH"` (Git Bash `python` is otherwise 3.14).
- From Python, `subprocess` `bash` resolves to the WSL launcher and fails; use `dispatch.find_bash()` (Git for Windows bash) to run `test_cmd`s programmatically.
- Pip installs in the background get cut off when the launching shell exits; run `pip install` in the foreground.

## Versions (installed 2026-12-14, Python 3.12.10)
pydantic 2.14.4, fastapi 0.168.0, httpx 0.29.0, langchain-core 1.9.4, langchain-openai 1.8.9, langgraph 1.3.3,
langgraph-checkpoint-sqlite 3.2.0, **mcp 1.29/1.30 (pinned <2; FastMCP v1 API, `streamable_http_client`)**, a2a-sdk 1.4.1,
openai 3.68.0, azure-identity 1.27.1, PyJWT 2.15.1, xhtml2pdf 0.2.29, bandit 1.9.4, semgrep 1.189.0, ruff 0.17.7.
Gitleaks 8.30.1 binary in `.tools/gitleaks/` (gitignored). Not installed: agent-framework, azure-ai-projects.
