#!/usr/bin/env bash
# Run CodeGuardian natively (local mode, no containers): repo-mcp :8101, analysis-mcp :8102, [github-mcp :8103], orchestrator :8000.
#   bash scripts/run_local.sh [--with-github]
# Needs .venv (Python 3.12), `az login` (Azure OpenAI is keyless) and a .env copied from .env.example with at least
# INTERNAL_API_KEY, API_KEY, REVIEWER_KEY, WEBHOOK_SECRET, COSMOS_ENDPOINT, AOAI_ENDPOINT, AOAI_API_VERSION, CHAT_DEPLOYMENT,
# EMBED_DEPLOYMENT. github-mcp (PR mode only) also needs the GitHub App keys, so it starts only with --with-github.
# Logs: .work/logs/<service>.log.   Stop everything: Ctrl-C in this terminal (or `kill` the PIDs printed below).
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

WITH_GITHUB=""; [ "${1:-}" = "--with-github" ] && WITH_GITHUB=1
if   [ -x .venv/Scripts/python.exe ]; then PY=.venv/Scripts/python.exe
elif [ -x .venv/bin/python ];         then PY=.venv/bin/python
else echo "No .venv found: py -3.12 -m venv .venv && .venv/Scripts/pip install -r requirements.txt" >&2; exit 1; fi

# local-mode defaults (an exported/.env value wins): state in ./.work, file:// clones allowed so you can scan a local folder
export WORK_DIR="${WORK_DIR:-./.work}" STORE_BACKEND="${STORE_BACKEND:-local}" RAG_BACKEND="${RAG_BACKEND:-local}" REPORT_BACKEND="${REPORT_BACKEND:-local}"
export ALLOW_LOCAL_CLONE="${ALLOW_LOCAL_CLONE:-true}" AGENT_MODE="${AGENT_MODE:-inprocess}"
export REPO_MCP_URL="${REPO_MCP_URL:-http://localhost:8101/mcp}" ANALYSIS_MCP_URL="${ANALYSIS_MCP_URL:-http://localhost:8102/mcp}" GITHUB_MCP_URL="${GITHUB_MCP_URL:-http://localhost:8103/mcp}"
mkdir -p "$WORK_DIR/logs"
# analysers installed by tools/ (gitleaks) and the venv must be on PATH for analysis-mcp
export PATH="$PWD/.venv/Scripts:$PWD/.venv/bin:$PWD/.tools/gitleaks:$PATH"

PIDS=()
cleanup() { echo; echo "stopping ${#PIDS[@]} processes..."; for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; exit 0; }
trap cleanup INT TERM

start() { # name port module
  PORT="$2" "$PY" -m "$3" > "$WORK_DIR/logs/$1.log" 2>&1 &
  PIDS+=("$!"); echo "started $1 on :$2 (pid $!, log $WORK_DIR/logs/$1.log)"
}
wait_up() { # name port
  for _ in $(seq 1 40); do curl -fs "http://localhost:$2/health" >/dev/null 2>&1 && { echo "  $1 is UP"; return 0; }; sleep 1; done
  echo "  $1 did not come up - see $WORK_DIR/logs/$1.log" >&2; return 1
}

start repo-mcp 8101 mcp_servers.repo_mcp.server
start analysis-mcp 8102 mcp_servers.analysis_mcp.server
[ -n "$WITH_GITHUB" ] && start github-mcp 8103 mcp_servers.github_mcp.server
start orchestrator 8000 services.orchestrator.main

ok=0
wait_up repo-mcp 8101 || ok=1; wait_up analysis-mcp 8102 || ok=1
[ -n "$WITH_GITHUB" ] && { wait_up github-mcp 8103 || ok=1; }
wait_up orchestrator 8000 || ok=1
[ $ok -ne 0 ] && { cleanup; }

cat <<MSG

CodeGuardian is running (local mode). Try:
  curl -s -X POST http://localhost:8000/scans -H "X-API-Key: \$API_KEY" -H "Content-Type: application/json" \\
       -d '{"repo_url":"https://github.com/<owner>/<repo>","ref":"main"}'
  curl -s http://localhost:8000/scans/<scan_id> -H "X-API-Key: \$API_KEY"
Reports (local backend): $WORK_DIR/reports/<scan_id>/report.{html,pdf,json}
Press Ctrl-C to stop all processes.
MSG
wait
