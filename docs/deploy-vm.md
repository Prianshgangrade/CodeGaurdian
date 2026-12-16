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

## Security notes for this mode
- Uploaded archives are validated and unpacked by plain Python (no zip-slip, no symlinks, size and file-count limits) and **never executed**; analysers read them as text only. Files such as `.env`, `*.pem`, `*.key` are never read or sent to the model.
- Only the orchestrator publishes a port. repo-mcp, analysis-mcp and github-mcp are reachable only inside the compose network, and need the shared `INTERNAL_API_KEY`.
- The uploads volume is read-only for repo-mcp; analysis-mcp sees only the scan workspace, read-only.
- Anyone with `API_KEY` can start scans (they spend model tokens). Keep the port firewalled or behind HTTPS, rotate keys by editing `.env` and restarting.
- The Azure OpenAI key lives only in the VM's `.env`. Never bake it into an image or commit it.
