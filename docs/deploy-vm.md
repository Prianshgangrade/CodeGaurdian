# Run CodeGuardian on your own VM (Docker, no Azure roles needed)

This is the self-hosted mode (decision D19). Everything runs in containers on one VM with **local backends**: run history and
memory in SQLite, the security knowledge base as a local vector file, reports as files, all in Docker volumes. The only cloud call is
**Azure OpenAI** (via the API key, decision D18). No Cosmos, AI Search, Blob, Key Vault, registry or managed identity is used.

What you get: a web UI (scan a GitHub link, upload a `.zip`, see runs / PRs / findings / reports, reviewer override) plus the PR gate when you add a GitHub App.

## 0. What the VM needs
- Linux VM (Ubuntu 22.04/24.04 recommended; 2 vCPU / 4 GB RAM for scans only, **8 GB RAM** when running Prometheus/Grafana/Tempo + ELK together), outbound internet (Azure OpenAI, GitHub, PyPI/Docker images).
- Inbound: **8000** (or **80/443** with HTTPS). Restrict it with the cloud firewall to the people (and GitHub, if you use PR gating) who need it.
- Azure OpenAI endpoint, API key, chat deployment name and embedding deployment name (the values you already use locally).

### Install Docker Engine + Compose plugin on the VM (Ubuntu / Debian)
Run these commands inside your SSH session on the VM:
```bash
sudo apt-get update && sudo apt-get install -y ca-certificates curl git
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
sudo apt-get update && sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker "$USER"
```
Log out and reconnect (`exit`, then `ssh ...`) so the `docker` group applies, then verify with `docker compose version`.

> Note on Dockerfiles: `docker compose build` on the VM builds the service and MCP images cleanly with `opentelemetry-exporter-otlp-proto-http` included; if a build fails, send the error text.

## 1. Clone the repo and copy `.env` to the VM
On the VM:
```bash
git clone https://github.com/Prianshgangrade/CodeGaurdian.git codeguardian && cd codeguardian
```
Option A — **Copy your existing local `.env` from your Windows PC** (run in PowerShell on your PC, not on the VM):
```powershell
scp .env <vm-user>@<vm-ip>:~/codeguardian/.env
```
Then back on the VM, make sure the local-mode flags (`STORE_BACKEND=local`, `RAG_BACKEND=local`, `REPORT_BACKEND=local`) are set and lock down permissions:
```bash
cd ~/codeguardian
chmod 600 .env
```
Option B — **Start from `.env.vm.example` on the VM** (if not copying a local `.env`):
```bash
cp .env.vm.example .env
for k in INTERNAL_API_KEY API_KEY REVIEWER_KEY WEBHOOK_SECRET; do echo "$k=$(openssl rand -hex 24)"; done
nano .env       # fill AOAI_ENDPOINT, AOAI_API_KEY, CHAT_DEPLOYMENT, EMBED_DEPLOYMENT
chmod 600 .env
```
`.env` is git-ignored: never commit it. `API_KEY` is what people type into the UI; `REVIEWER_KEY` unlocks the override button.

## 2. Build and start
```bash
docker compose up -d --build
docker compose ps                         # orchestrator, repo-mcp, analysis-mcp should be "healthy"
curl http://localhost:8000/health         # {"status":"UP","service":"orchestrator"}
```

## 3. Load the security knowledge base (once)
This embeds the 95-chunk CWE / OWASP / remediation notes with your embedding deployment and stores them in the `state` volume:
```bash
docker compose run --rm orchestrator python -m rag.ingest
```
Without it scans still work but findings carry no source citations.

## 4. Use it
Open `http://<vm-ip>:8000/`, enter the **API key** (and the reviewer key if you review), press *Connect*.
- **GitHub link**: paste `https://github.com/owner/repo`, Start scan.
- **Upload**: zip the project folder (for example `evaluation/seeded_repo`) and drop the zip on the upload box.
- A scan takes about 3 to 6 minutes. Open the row to see findings (click one for evidence, explanation, fix and sources), the HTML report, PDF and JSON.
- **Mark as false positive** hides that finding in later scans of the same repository (fingerprint memory).

Command-line equivalent: `curl -H "X-API-Key: $API_KEY" -H 'Content-Type: application/json' -d '{"repo_url":"https://github.com/o/r"}' http://localhost:8000/scans`.

## 5. Pull requests
Follow [github-app-setup.md](github-app-setup.md), then `docker compose --profile github up -d` (for HTTPS via Caddy add `-f docker-compose.yml -f docker-compose.https.yml` and set `DOMAIN` in `.env`; close port 8000 in the firewall).
Try the whole PR path first with no GitHub at all: `python scripts/pr_demo.py` (needs the local Python venv; see README).

## 6. Operate
| Task | Command |
|---|---|
| Logs | `docker compose logs -f orchestrator` (JSON lines; secrets are masked) |
| Restart | `docker compose restart orchestrator` (runs that were in progress are marked failed) |
| Update | `git pull && docker compose up -d --build` |
| Stop | `docker compose down` (data stays in volumes) |
| Wipe all data | `docker compose down -v` |
| Back up history and reports | `docker run --rm -v codeguardian_state:/s -v "$PWD":/b alpine tar czf /b/state.tgz -C /s .` |
| A2A mode (separate agent containers) | `AGENT_MODE=a2a docker compose --profile a2a up -d --build` |

## 7. Monitoring, Traceability, Service Map & Slack Alerts (Prometheus + Alertmanager + Tempo + Grafana, decision D20)
Six more containers: **Prometheus** (metrics), **Alertmanager** (routes firing alerts to Slack when `SLACK_WEBHOOK_URL` is set), **Grafana** (dashboards + log/trace correlation), **Tempo** (OpenTelemetry distributed traces on internal OTLP HTTP `:4318` + `metrics_generator` service map & span RED metrics), **cAdvisor** (CPU / memory / network / disk per container) and **node-exporter** (the VM itself). The orchestrator exports its own `codeguardian_*` metrics on an internal port (9100) that is never published. When `OTEL_EXPORTER_OTLP_ENDPOINT=http://tempo:4318` is set in `.env`, every service exports spans (`scan.run`, `graph.*`, `a2a.*`, `mcp.*`, `llm.*`, HTTP routes excluding `/health`) and embeds `trace_id`/`span_id` into its JSON log lines.
```bash
echo "GRAFANA_ADMIN_PASSWORD=$(openssl rand -hex 16)" >> .env       # required; read it back with: grep GRAFANA_ADMIN_PASSWORD .env
echo "OTEL_EXPORTER_OTLP_ENDPOINT=http://tempo:4318" >> .env       # enables distributed traces in Tempo
# optional: send firing alerts to Slack (never commit .env)
echo "SLACK_WEBHOOK_URL=https://hooks.slack.com/services/..." >> .env
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml ps
```
To also see **logs and Trace ↔ Log jumps inside Grafana**, run with ELK as well (Section 8 sets `ELASTIC_PASSWORD` and `ELK_SERVICE_PASSWORD`, and `es-setup` creates the read-only `codeguardian_reader` user that Grafana's Elasticsearch datasource uses):
```bash
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml -f docker-compose.elk.yml up -d --build
```
Grafana and Prometheus listen on the VM's loopback only (host ports **3001** and **9091**, leaving 3000/9090 free for other apps on the VM; the rule is that just the orchestrator is reachable from outside). Open Grafana with an SSH tunnel from your own computer:
```powershell
ssh -L 3001:localhost:3001 -L 9091:localhost:9091 <vm-user>@<vm-ip>      # keep this window open
```
then browse to `http://localhost:3001`, user `admin`, the password above. Three dashboards are provisioned in the folder **CodeGuardian** (the Overview is the home page):
- **CodeGuardian - Overview**: scans finished, running now, failed, PR block rate, validator rejection rate, tokens per scan (the tiles of `infra/workbook.json`), plus scans over time, outcome, duration (avg and p95), findings by severity, PR gate decisions, token and tool-call usage, API request rate / latency / errors and the firing alerts.
- **CodeGuardian - Infrastructure**: per-container CPU, memory, network, disk I/O, uptime and restarts, and VM CPU / memory / disk / load.
- **CodeGuardian - Traceability & Logs**: Tempo trace search (recent traces + failed/slow traces + span waterfall), live **Service Map** (`nodeGraph`) and Span RED metrics (REQ/s, p95 latency, error rate per LangGraph node & MCP tool), Elasticsearch log volume by level/service/kind, **Follow a scan** (`$scan_id`), **MCP tool calls**, and **Errors & warnings**. Expand any log row to click **View Trace in Tempo**, or click **Logs for this span** inside a Tempo trace!

Run a scan (the UI's demo button) and Overview + Traceability & Logs fill in within 15 to 30 seconds. Alert rules (orchestrator down, scan failed, slow scans, container restarted, low memory or disk) are in `infra/monitoring/prometheus/alerts.yml`; they show in Grafana under *Alerting* and **Alertmanager** pushes them to Slack automatically when `SLACK_WEBHOOK_URL` is set in `.env`.
To publish Grafana directly instead of tunnelling, put `GRAFANA_BIND=0.0.0.0` in `.env`, recreate, and add an Azure inbound rule for port `3001` (or your `GRAFANA_PORT`) limited to your own IP. Data lives in the `prometheus_data`, `alertmanager_data`, `grafana_data`, and `tempo_data` volumes (retention 15 days for Prometheus, 14 days for Tempo). Edit dashboards by changing the JSON in `infra/monitoring/grafana/dashboards/` and `git pull`; they reload within 30 seconds.
Stop only the monitoring: `docker compose -f docker-compose.yml -f docker-compose.monitoring.yml stop prometheus alertmanager tempo grafana cadvisor node-exporter`. Always pass all `-f` files for later commands, or compose will treat the monitoring/ELK containers as orphans.

## 8. Logs: Elasticsearch + Logstash + Kibana + Filebeat (optional, decision D21)
Prometheus and Grafana (section 7) show **numbers**. This stack shows the **log lines**: search every container's output in one place, follow one scan across all services by its `scan_id`, chart errors over time. Four containers plus two one-shot setup jobs:

| Container | Job |
|---|---|
| `filebeat` | reads the log files Docker already keeps for every container and ships them (our services are unchanged and keep printing to stdout, so `docker compose logs` still works) |
| `logstash` | parses our JSON lines, takes the time from `ts`, keeps `level`, `service`, `scan_id`, `request_id` searchable, masks token-shaped strings again |
| `elasticsearch` | stores one index per day (`codeguardian-logs-YYYY.MM.dd`), deleted after 14 days |
| `kibana` | the web UI and the dashboards **CodeGuardian - Logs** and **CodeGuardian - Traceability** |
| `es-setup`, `kibana-setup` | run once at start: retention policy, index template, a write-only user for Logstash; then import the Kibana dashboard |

**Memory:** about 2.5 to 3 GB for this stack (heaps are capped). Together with the scan stack and monitoring use a VM with **8 GB**; check with `free -m` before and after.

```bash
cd ~/CodeGaurdian
for k in ELASTIC_PASSWORD ELK_SERVICE_PASSWORD; do sed -i "/^$k=/d" .env; echo "$k=$(openssl rand -hex 16)" >> .env; done   # letters and digits only
docker compose -f docker-compose.yml -f docker-compose.elk.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.elk.yml ps -a
```
With monitoring as well: `-f docker-compose.yml -f docker-compose.monitoring.yml -f docker-compose.elk.yml`. To avoid typing the files every time, add one line to `.env` and use plain `docker compose ...` from then on: `COMPOSE_FILE=docker-compose.yml:docker-compose.monitoring.yml:docker-compose.elk.yml`.
The first start pulls four images and takes a few minutes; `es-setup` and `kibana-setup` end as `Exited (0)`, which is correct. Check the config before the first start if you like (no Elasticsearch needed):
```bash
docker run --rm -e ELK_SERVICE_PASSWORD=x -v "$PWD/infra/elk/logstash/pipeline:/usr/share/logstash/pipeline:ro" docker.elastic.co/logstash/logstash:8.19.26 logstash -f /usr/share/logstash/pipeline/logstash.conf -t
```
It must end with `Configuration OK`.

Kibana listens on the VM's loopback only. From your PC: `ssh -L 5601:localhost:5601 azureuser@<vm-ip>`, open `http://localhost:5601`, user `elastic`, password = `ELASTIC_PASSWORD` from `.env` (`grep ELASTIC_PASSWORD .env`). Two dashboards are imported: **CodeGuardian - Logs** (the home page: errors, warnings, lines by service, lines over time by level, top errors, and tables of the latest errors and latest lines) and **CodeGuardian - Traceability** (MCP tool calls, failed tool calls, log kinds, scan breakdown by `cg.scan_id`, tool count/avg/p95/max duration table, Auth & HTTP 4xx/5xx error table, and traced `cg.scan_id` / `cg.trace_id` events).
- **Follow one scan:** Discover (left menu), open the saved search *CodeGuardian - Follow one scan*, replace `PASTE-SCAN-ID-HERE` in the query with the scan id from the UI. Every service's lines for that run appear in time order.
- **Traceability.** Every line has a unique `cg.log_id` (and `cg.trace_id`/`cg.span_id` when OpenTelemetry tracing is enabled). A scan is followed by `cg.scan_id`: the orchestrator's lines and the MCP servers' lines both carry it. The saved search *CodeGuardian - MCP tool calls* (also a table on the dashboard) shows one line per tool call of repo-mcp, analysis-mcp and github-mcp: `cg.tool`, `cg.status` (ok or error), `cg.duration_ms`, `cg.error_code`. `cg.request_id` links the two sides of one call: the orchestrator sends it as `X-Request-Id`, the MCP server logs it and sends it back in the response. Elasticsearch uses `cg.log_id` as the document id, so a line that Filebeat delivers twice is stored once.
- **Cutting the noise.** Every line has `cg.kind`: `scan` (any line of a scan), `tool_call` (one MCP tool call), `app` (our services outside a scan), `access` (a web server access line), `infra` (Grafana, Prometheus, cAdvisor, node-exporter). In the search bar of the dashboard type for example `cg.kind:(scan or tool_call)` to see only scan activity. Successful `GET /health` lines are not stored at all (a failing health check is). Levels of Grafana, Prometheus and node-exporter lines are read from their `level=...`, so their errors show up in *Errors and warnings*.
- Fields you can filter on: `cg.level`, `cg.service`, `cg.kind`, `cg.log_id`, `cg.scan_id`, `cg.request_id`, `cg.error_type`, `cg.tool`, `cg.status`, `cg.duration_ms`, `cg.error_code`, `compose_service`, `container.name`.
- Check that data is arriving: `docker compose -f docker-compose.yml -f docker-compose.elk.yml exec elasticsearch curl -s -u elastic:$(grep ^ELASTIC_PASSWORD= .env | cut -d= -f2) "localhost:9200/_cat/indices/codeguardian-logs-*?v"`.
- Filebeat needs the Docker socket (read-only) to learn container names and runs as root to read `/var/lib/docker/containers`; nothing else in this stack does. To publish Kibana instead of tunnelling set `KIBANA_BIND=0.0.0.0` and limit port 5601 in the firewall.
- Wipe the log data only: `docker compose -f docker-compose.yml -f docker-compose.elk.yml down` then `docker volume rm codegaurdian_elasticsearch_data codegaurdian_filebeat_data`.

## Security notes for this mode
- Uploaded archives are validated and unpacked by plain Python (no zip-slip, no symlinks, size and file-count limits) and **never executed**; analysers read them as text only. Files such as `.env`, `*.pem`, `*.key` are never read or sent to the model.
- Only the orchestrator publishes a port. repo-mcp, analysis-mcp and github-mcp are reachable only inside the compose network, and need the shared `INTERNAL_API_KEY`.
- The uploads volume is read-only for repo-mcp; analysis-mcp sees only the scan workspace, read-only.
- Anyone with `API_KEY` can start scans (they spend model tokens). Keep the port firewalled or behind HTTPS, rotate keys by editing `.env` and restarting.
- The Azure OpenAI key lives only in the VM's `.env`. Never bake it into an image or commit it.
