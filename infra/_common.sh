# Sourced by build_push.sh / deploy.sh / teardown.sh / scan_images.sh. Not run directly.
# Provides: getv (read a key from .env, else .env.example), run (execute or, with --dry-run, only print), SERVICES table.
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'   # Git Bash must not rewrite /subscriptions/... arguments
cd "$(dirname "${BASH_SOURCE[0]}")/.."

SRC=.env; [ -f .env ] || SRC=.env.example
getv() { grep -E "^$1=" "$SRC" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '\r' || true; }
need() { local v; v="$(getv "$1")"; if [ -n "$v" ]; then echo "$v"; elif [ -n "${DRY:-}" ]; then echo "<$1>"; else echo "Set $1 in .env first" >&2; exit 1; fi; }
run() { if [ -n "${DRY:-}" ]; then echo "+ $*"; else echo "+ $1 $2 $3 ..." >&2; "$@"; fi; }
cap() { local ph="$1"; shift; if [ -n "${DRY:-}" ]; then echo "+ $* (captured)" >&2; echo "$ph"; else "$@"; fi; }

# name|dockerfile dir|port|kind   (kind: app = orchestrator, agent = A2A agent, mcp = MCP server). Order = deploy order.
SERVICES="repo-mcp|mcp_servers/repo_mcp|8101|mcp
analysis-mcp|mcp_servers/analysis_mcp|8102|mcp
github-mcp|mcp_servers/github_mcp|8103|mcp
scanner-agent|services/scanner_agent|8001|agent
validator-agent|services/validator_agent|8002|agent
report-agent|services/report_agent|8003|agent
report-validator-agent|services/report_validator_agent|8004|agent
pr-gate-agent|services/pr_gate_agent|8005|agent
orchestrator|services/orchestrator|8000|app"

short_sha() { git rev-parse --short HEAD 2>/dev/null || echo dev; }
