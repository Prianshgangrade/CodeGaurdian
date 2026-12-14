#!/usr/bin/env bash
# Quality gate: ruff lint + format check + unit tests per service, plus harness integrity checks.
#
#   bash harness/quality_gate.sh [TARGET] [--quick] [--strict]
#
#   TARGET   all (default) | harness | <service key from harness/hooks/dispatch.py SERVICES>
#   --quick  unit tests only: pytest -m "not azure and not e2e" (used by the Stop hook; no network, no Azure)
#   --strict a service dir that does not exist yet counts as FAIL (use for the final run)
#
# Exit code: 0 = everything PASS/SKIP, 1 = at least one FAIL.
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2

TARGET="all"; QUICK=""; STRICT=""
for a in "$@"; do
  case "$a" in
    --quick) QUICK=1 ;; --strict) STRICT=1 ;;
    -h|--help) sed -n '2,11p' "${BASH_SOURCE[0]}"; exit 0 ;;
    -*) echo "unknown option $a"; exit 2 ;;
    *) TARGET="$a" ;;
  esac
done

if   [ -x .venv/Scripts/python.exe ]; then PY=.venv/Scripts/python.exe
elif [ -x .venv/bin/python ];         then PY=.venv/bin/python
else PY="$(command -v python || command -v python3 || echo python)"; fi

FAILS=0; SUMMARY=""
record() { SUMMARY="${SUMMARY}$(printf '%-5s %-28s %s' "$1" "$2" "${3:-}")"$'\n'; [ "$1" = "FAIL" ] && FAILS=$((FAILS + 1)); return 0; }

step() { # name cmd...
  local name="$1"; shift; local out; out="$(mktemp)"
  if "$@" >"$out" 2>&1; then record PASS "$name"; else record FAIL "$name" "(exit $?)"; tail -n 40 "$out" | sed 's/^/      /'; fi
  rm -f "$out"
}

harness_checks() {
  step "harness:check-features"   "$PY" harness/hooks/dispatch.py check-features
  step "harness:check-boundaries" "$PY" harness/hooks/dispatch.py check-boundaries
}

service_checks() { # key
  local key="$1" dir
  dir="$("$PY" harness/hooks/dispatch.py service-dir "$key")"
  if [ -z "$dir" ]; then record SKIP "$key" "(no source dir)"; return; fi
  if [ ! -d "$dir" ]; then
    if [ -n "$STRICT" ]; then record FAIL "$key" "($dir missing)"; else record SKIP "$key" "($dir not built yet)"; fi
    return
  fi
  if "$PY" -m ruff --version >/dev/null 2>&1; then
    step "$key:ruff-check"  "$PY" -m ruff check "$dir"
    step "$key:ruff-format" "$PY" -m ruff format --check "$dir"
  else
    record SKIP "$key:ruff" "(ruff not installed in venv)"
  fi
  if [ -d "$dir/tests" ] || ls "$dir"/test_*.py >/dev/null 2>&1; then
    local marks=(); [ -n "$QUICK" ] && marks=(-m "not azure and not e2e")
    local out; out="$(mktemp)"
    "$PY" -m pytest "$dir" -q "${marks[@]}" >"$out" 2>&1; local rc=$?
    if   [ $rc -eq 0 ]; then record PASS "$key:pytest"
    elif [ $rc -eq 5 ]; then record SKIP "$key:pytest" "(no tests selected)"
    else record FAIL "$key:pytest" "(exit $rc)"; tail -n 40 "$out" | sed 's/^/      /'; fi
    rm -f "$out"
  else
    record SKIP "$key:pytest" "(no tests yet)"
  fi
}

case "$TARGET" in
  harness) harness_checks ;;
  all)
    harness_checks
    for k in $("$PY" - <<'PYEOF'
import sys; sys.path.insert(0, "harness/hooks")
import dispatch; print(" ".join(k for k, v in dispatch.SERVICES.items() if v))
PYEOF
); do service_checks "$k"; done ;;
  *) harness_checks; service_checks "$TARGET" ;;
esac

echo "---- quality gate: target=$TARGET ${QUICK:+quick }----"
printf '%s' "$SUMMARY"
[ "$FAILS" -eq 0 ] && echo "RESULT: PASS" || echo "RESULT: FAIL ($FAILS)"
[ "$FAILS" -eq 0 ]
