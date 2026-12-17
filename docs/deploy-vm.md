# Run CodeGuardian on your own VM (Docker, no Azure roles needed)

This is the self-hosted mode (decision D19). Everything runs in containers on one VM with **local backends**: run history and
memory in SQLite, the security knowledge base as a local vector file, reports as files, all in Docker volumes. The only cloud call is
**Azure OpenAI** (via the API key, decision D18). No Cosmos, AI Search, Blob, Key Vault, registry or managed identity is used.

What you get: a web UI (scan a GitHub link, upload a `.zip`, see runs / PRs / findings / reports, reviewer override) plus the PR gate when you add a GitHub App.

## 0. What the VM needs
- Linux VM (2 vCPU / 4 GB RAM is enough, 8 GB is comfortable: Semgrep is the heavy part), Docker Engine with the compose plugin, outbound internet (Azure OpenAI, GitHub, PyPI during the build).
- Inbound: **8000** (or **80/443** with HTTPS). Restrict it with the cloud firewall to the people (and GitHub, if you use PR gating) who need it.
- Azure OpenAI endpoint, API key, chat deployment name and embedding deployment name (the values you already use locally).

> The Dockerfiles in this repo were written and reviewed but have not been built on the machine they were developed on (Docker Desktop was unavailable there). The first `docker compose build` on the VM is their first real build; if one fails, send the error text.

## 1. Get the code and configure
```bash
git clone <your repo url> codeguardian && cd codeguardian      # or copy the folder to the VM
cp .env.vm.example .env
# generate the four secrets and paste them in .env (INTERNAL_API_KEY, API_KEY, REVIEWER_KEY, WEBHOOK_SECRET)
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

## 7. Monitoring: Prometheus + Grafana (optional, decision D20)
Four more containers: **Prometheus** (stores the metrics), **Grafana** (dashboards), **cAdvisor** (CPU / memory / network / disk per container) and **node-exporter** (the VM itself). The orchestrator exports its own `codeguardian_*` metrics on an internal port (9100) that is never published.
```bash
echo "GRAFANA_ADMIN_PASSWORD=$(openssl rand -hex 16)" >> .env       # required; read it back with: grep GRAFANA_ADMIN_PASSWORD .env
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml ps
```
Grafana and Prometheus listen on the VM's loopback only (the rule is that just the orchestrator is reachable from outside). Open Grafana with an SSH tunnel from your own computer:
```powershell
ssh -L 3000:localhost:3000 -L 9090:localhost:9090 azureuser@<vm-ip>      # keep this window open
```
then browse to `http://localhost:3000`, user `admin`, the password above. Two dashboards are provisioned in the folder **CodeGuardian** (the Overview is the home page):
- **CodeGuardian - Overview**: scans finished, running now, failed, PR block rate, validator rejection rate, tokens per scan (the tiles of `infra/workbook.json`), plus scans over time, outcome, duration (avg and p95), findings by severity, PR gate decisions, token and tool-call usage, API request rate / latency / errors and the firing alerts.
- **CodeGuardian - Infrastructure**: per-container CPU, memory, network, disk I/O, uptime and restarts, and VM CPU / memory / disk / load.

Run a scan (the UI's demo button) and the Overview fills in within 15 to 30 seconds. Alert rules (orchestrator down, scan failed, slow scans, container restarted, low memory or disk) are in `infra/monitoring/prometheus/alerts.yml`; they show in Grafana under *Alerting*, but nothing is sent anywhere until you add an Alertmanager.
To publish Grafana directly instead of tunnelling, put `GRAFANA_BIND=0.0.0.0` in `.env`, recreate, and add an Azure inbound rule for port 3000 limited to your own IP. Data lives in the `prometheus_data` and `grafana_data` volumes (retention 15 days, `PROMETHEUS_RETENTION` changes it). Edit dashboards by changing the JSON in `infra/monitoring/grafana/dashboards/` and `git pull`; they reload within 30 seconds.
Stop only the monitoring: `docker compose -f docker-compose.yml -f docker-compose.monitoring.yml stop prometheus grafana cadvisor node-exporter`. Always pass both `-f` files for later commands, or compose will treat the monitoring containers as orphans.

## 8. Logs: Elasticsearch + Logstash + Kibana + Filebeat (optional, decision D21)
Prometheus and Grafana (section 7) show **numbers**. This stack shows the **log lines**: search every container's output in one place, follow one scan across all services by its `scan_id`, chart errors over time. Four containers plus two one-shot setup jobs:

| Container | Job |
|---|---|
| `filebeat` | reads the log files Docker already keeps for every container and ships them (our services are unchanged and keep printing to stdout, so `docker compose logs` still works) |
| `logstash` | parses our JSON lines, takes the time from `ts`, keeps `level`, `service`, `scan_id`, `request_id` searchable, masks token-shaped strings again |
| `elasticsearch` | stores one index per day (`codeguardian-logs-YYYY.MM.dd`), deleted after 14 days |
| `kibana` | the web UI and the dashboard **CodeGuardian - Logs** |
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

Kibana listens on the VM's loopback only. From your PC: `ssh -L 5601:localhost:5601 azureuser@<vm-ip>`, open `http://localhost:5601`, user `elastic`, password = `ELASTIC_PASSWORD` from `.env` (`grep ELASTIC_PASSWORD .env`). The dashboard **CodeGuardian - Logs** is the home page: errors, warnings, lines by service, lines over time by level, top errors, and tables of the latest errors and latest lines.
- **Follow one scan:** Discover (left menu), open the saved search *CodeGuardian - Follow one scan*, replace `PASTE-SCAN-ID-HERE` in the query with the scan id from the UI. Every service's lines for that run appear in time order.
- **Traceability.** Every line has a unique `cg.log_id`. A scan is followed by `cg.scan_id`: the orchestrator's lines and the MCP servers' lines both carry it. The saved search *CodeGuardian - MCP tool calls* (also a table on the dashboard) shows one line per tool call of repo-mcp, analysis-mcp and github-mcp: `cg.tool`, `cg.status` (ok or error), `cg.duration_ms`, `cg.error_code`. `cg.request_id` links the two sides of one call: the orchestrator sends it as `X-Request-Id`, the MCP server logs it and sends it back in the response. Elasticsearch uses `cg.log_id` as the document id, so a line that Filebeat delivers twice is stored once.
- Fields you can filter on: `cg.level`, `cg.service`, `cg.log_id`, `cg.scan_id`, `cg.request_id`, `cg.error_type`, `cg.tool`, `cg.status`, `cg.duration_ms`, `cg.error_code`, `compose_service`, `container.name`.
- Check that data is arriving: `docker compose -f docker-compose.yml -f docker-compose.elk.yml exec elasticsearch curl -s -u elastic:$(grep ^ELASTIC_PASSWORD= .env | cut -d= -f2) "localhost:9200/_cat/indices/codeguardian-logs-*?v"`.
- Filebeat needs the Docker socket (read-only) to learn container names and runs as root to read `/var/lib/docker/containers`; nothing else in this stack does. To publish Kibana instead of tunnelling set `KIBANA_BIND=0.0.0.0` and limit port 5601 in the firewall.
- Wipe the log data only: `docker compose -f docker-compose.yml -f docker-compose.elk.yml down` then `docker volume rm codegaurdian_elasticsearch_data codegaurdian_filebeat_data`.

## Security notes for this mode
- Uploaded archives are validated and unpacked by plain Python (no zip-slip, no symlinks, size and file-count limits) and **never executed**; analysers read them as text only. Files such as `.env`, `*.pem`, `*.key` are never read or sent to the model.
- Only the orchestrator publishes a port. repo-mcp, analysis-mcp and github-mcp are reachable only inside the compose network, and need the shared `INTERNAL_API_KEY`.
- The uploads volume is read-only for repo-mcp; analysis-mcp sees only the scan workspace, read-only.
- Anyone with `API_KEY` can start scans (they spend model tokens). Keep the port firewalled or behind HTTPS, rotate keys by editing `.env` and restarting.
- The Azure OpenAI key lives only in the VM's `.env`. Never bake it into an image or commit it.
