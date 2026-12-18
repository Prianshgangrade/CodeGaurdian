"""The LangGraph workflow (context/04 section 9, context/03 ScanState). Nodes call agents through an AgentClient."""

from __future__ import annotations

import operator
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any, Literal, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Send

from common.config import Settings
from common.gate import decide
from common.logging import bind, get_logger
from common.mcp_client import McpToolError, ToolClient
from common.telemetry import get_tracer, span_error
from common.timeutil import now_iso
from services.orchestrator.clients.agents import AgentClient, AgentError

log = get_logger("orchestrator")
MAX_RETRIES = 2
GROUP_SIZE = 10
TOOLS_USED = ["semgrep", "bandit", "pip-audit", "gitleaks", "ruff"]


def add_unique(a: list[dict], b: list[dict]) -> list[dict]:
    """Reducer for candidate_findings: merge parallel scan groups, dedupe on fingerprint (fallback id)."""
    out, seen = list(a or []), {f.get("fingerprint") or f["id"] for f in (a or [])}
    for f in b or []:
        k = f.get("fingerprint") or f["id"]
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out


def first_failure(a: dict | None, b: dict | None) -> dict | None:
    return a or b


class ScanState(TypedDict, total=False):
    scan_id: str
    repo: str
    ref: str
    mode: Literal["full", "pr"]
    repo_url: str
    commit: str
    pr: dict | None
    file_inventory: list[str]
    files_skipped: list[dict]
    candidate_findings: Annotated[list[dict], add_unique]
    scan_parts: Annotated[list[dict], operator.add]
    validated_findings: list[dict]
    suppressed: list[dict]
    rejected: list[dict]
    report_draft: dict
    report_status: Literal["approved", "defects"] | None
    report_defects: list[dict]
    report_checks: list[dict]
    report_links: dict | None
    retry_count: int
    decision: dict | None
    override: dict | None
    failure: Annotated[dict | None, first_failure]
    errors: Annotated[list[str], operator.add]
    started_at: float
    deadline: float


@dataclass
class GraphDeps:
    cfg: Settings
    agents: AgentClient
    tools: ToolClient  # repo-mcp + github-mcp tools
    on_status: Callable[[str, str], None] | None = None  # (scan_id, status) hook for run records
    clock: Callable[[], float] = time.time


# ----------------------------------------------------------------------------------------- pure helpers
def group_files(paths: list[str], size: int = GROUP_SIZE) -> list[list[str]]:
    """Group by top-level directory (root files together), at most `size` files per group; deterministic."""
    by_dir: dict[str, list[str]] = {}
    for p in sorted(paths):
        by_dir.setdefault(p.split("/")[0] if "/" in p else ".", []).append(p)
    return [files[i : i + size] for _, files in sorted(by_dir.items()) for i in range(0, len(files), size)]


def import_regex(path: str) -> str:
    """Regex matching `import <module>` / `from <pkg>.<module> import ...` for a changed .py file."""
    stem = path[:-3] if path.endswith(".py") else path
    last = stem.split("/")[-1]
    if last == "__init__":
        last = stem.split("/")[-2] if "/" in stem else last
    last = re.escape(last)
    return rf"^\s*(?:from\s+[\w.]*\b{last}\b|import\s+[\w., ]*\b{last}\b)"


def route_after_report_check(s: ScanState) -> str:
    if s.get("failure"):
        return "fail"
    if s.get("report_status") == "approved":
        return "decide_pr" if s.get("mode") == "pr" else "publish"
    return "build_report" if s.get("retry_count", 0) < MAX_RETRIES else "fail"


def route_after_publish(s: ScanState) -> str:
    d = s.get("decision") or {}
    if s.get("failure"):
        return "fail"
    if s.get("mode") == "pr" and d.get("decision") == "BLOCK" and d.get("overridable") and not d.get("overridden"):
        return "human_review"
    return END


def route_after_human_review(s: ScanState) -> str:
    o = s.get("override") or {}
    return "publish" if o.get("user") and str(o.get("reason", "")).strip() else END


def counts_of(findings: list[dict]) -> dict[str, int]:
    c = {"critical": 0, "major": 0, "minor": 0, "info": 0}
    for f in findings:
        c[f["severity"]] += 1
    return c


def merge_scope(s: ScanState, cfg: Settings) -> dict:
    parts = s.get("scan_parts") or []
    scanned = sorted({p for part in parts for p in part.get("files_scanned", [])})
    skipped = list(s.get("files_skipped") or []) + [x for part in parts for x in part.get("files_skipped", [])]
    cites = sorted({c for f in s.get("validated_findings", []) for c in f.get("citations", [])})
    return {
        "files_scanned": scanned,
        "files_skipped": skipped,
        "tools": [{"name": n, "version": "unknown"} for n in TOOLS_USED],
        "knowledge_sources": cites,
        "partial": any(p.get("partial") for p in parts) or over_token_budget(s, cfg),
        "tool_errors": [e for part in parts for e in part.get("tool_errors", [])],
        "limits": {
            "max_files": cfg.max_files,
            "max_tokens_per_file": cfg.max_tokens_per_file,
            "max_tool_calls": cfg.max_tool_calls,
            "max_tokens_per_scan": cfg.max_tokens_per_scan,
        },
    }


def over_token_budget(s: ScanState, cfg: Settings) -> bool:
    """Scan usage summed across all parallel scanner calls reached MAX_TOKENS_PER_SCAN."""
    u = total_usage(s)
    return u["prompt_tokens"] + u["completion_tokens"] >= cfg.max_tokens_per_scan


def total_usage(s: ScanState) -> dict:
    u = {"prompt_tokens": 0, "completion_tokens": 0, "tool_calls": 0}
    for part in s.get("scan_parts") or []:
        for k in u:
            u[k] += int((part.get("usage") or {}).get(k, 0))
    return u


# ----------------------------------------------------------------------------------------- graph
def build_graph(deps: GraphDeps, checkpointer: Any = None):
    cfg, agents, tools = deps.cfg, deps.agents, deps.tools

    def failure_of(e: Exception, node: str) -> dict:
        if isinstance(e, AgentError):
            if e.kind == "unreachable":
                return {"reason": "agent_unreachable", "detail": f"{e.agent}: {e.detail}"}
            reason = "report_validation_failed" if node in ("build_report", "validate_report") else "scan_failed"
            return {"reason": reason, "detail": str(e)}
        if isinstance(e, McpToolError):
            return {"reason": "scan_failed", "detail": f"{node}: {e}"}
        return {"reason": "scan_failed", "detail": f"{node}: {type(e).__name__}: {e}"}

    def guarded(name: str):
        """Budget check before the node + convert any error into state.failure (never raise out of the graph)."""

        def deco(fn):
            def wrapper(s: ScanState) -> dict:
                sid = s.get("scan_id")
                attrs: dict[str, str] = {"cg.node": name}
                if sid:
                    attrs["cg.scan_id"] = str(sid)
                with (
                    bind(scan_id=sid),
                    get_tracer("codeguardian").start_as_current_span(f"graph.{name}", attributes=attrs) as span,
                ):
                    if s.get("failure"):
                        return {}
                    if deps.clock() > s.get("deadline", float("inf")):
                        span_error(span, "timeout")
                        return {"failure": {"reason": "timeout", "detail": f"time budget exceeded before {name}"}}
                    try:
                        return fn(s)
                    except Exception as e:  # noqa: BLE001
                        span_error(span, e)
                        log.warning("node failed", extra={"node": name, "error": f"{type(e).__name__}: {e}"})
                        f = failure_of(e, name)
                        return {"failure": f, "errors": [f"{name}: {f['detail']}"]}

            wrapper.__name__ = name
            return wrapper

        return deco

    def status(s: ScanState, st: str) -> None:
        if deps.on_status:
            deps.on_status(s["scan_id"], st)

    @guarded("prepare_repo")
    def prepare_repo(s: ScanState) -> dict:
        status(s, "running")
        sid = s["scan_id"]
        if s["mode"] == "full":
            clone = tools.call("clone_repo", repo_url=s["repo_url"], ref=s.get("ref", "main"), scan_id=sid)
            listing = tools.call("list_files", scan_id=sid, pattern="**/*.py", limit=cfg.max_files * 10)
            return {
                "commit": clone["commit"],
                "file_inventory": [f["path"] for f in listing["files"]],
                "files_skipped": listing.get("skipped", []),
            }
        pr = dict(s["pr"])
        gf = tools.call("get_pr_files", repo=s["repo"], pr_number=pr["number"])
        diff = tools.call("get_pr_diff", repo=s["repo"], pr_number=pr["number"])
        head = gf.get("head_sha") or pr["head_sha"]
        clone = tools.call(
            "clone_repo", repo_url=gf.get("head_clone_url") or pr["head_clone_url"], ref=head, scan_id=sid
        )
        changed = [f for f in gf["files"] if f.get("status") != "removed" and f["path"].endswith(".py")]
        neighbours: list[str] = []
        have = {f["path"] for f in changed}
        for f in changed:
            if len(neighbours) >= cfg.max_neighbours:
                break
            res = tools.call(
                "search_code", scan_id=sid, query=import_regex(f["path"]), regex=True, glob="**/*.py", max_results=50
            )
            for m in res.get("matches", []):
                if m["path"] not in have and m["path"] not in neighbours and len(neighbours) < cfg.max_neighbours:
                    neighbours.append(m["path"])
        pr.update(
            {
                "head_sha": head,
                "base_sha": gf.get("base_sha"),
                "patches": {f["path"]: f.get("patch") for f in changed},
                "diff_excerpt": (diff.get("diff") or "")[:20000],
                "neighbours": neighbours,
            }
        )
        return {
            "pr": pr,
            "commit": clone.get("commit", head),
            "file_inventory": [f["path"] for f in changed] + neighbours,
        }

    def route_after_prepare(s: ScanState):
        if s.get("failure"):
            return "fail"
        groups = group_files(s.get("file_inventory") or [])
        if not groups:
            return "validate_findings"
        patches = (s.get("pr") or {}).get("patches", {})
        return [
            Send(
                "scan",
                {
                    "scan_id": s["scan_id"],
                    "mode": s["mode"],
                    "deadline": s.get("deadline", float("inf")),
                    "group": g,
                    "patches": {p: patches.get(p) for p in g},
                },
            )
            for g in groups
        ]

    def scan(p: dict) -> dict:  # runs once per file group, in parallel (Send); the payload is `p`, not the whole state
        sid = p["scan_id"]
        with (
            bind(scan_id=sid),
            get_tracer("codeguardian").start_as_current_span(
                "graph.scan", attributes={"cg.node": "scan", "cg.scan_id": str(sid), "cg.files": len(p["group"])}
            ) as span,
        ):
            if deps.clock() > p.get("deadline", float("inf")):
                span_error(span, "timeout")
                return {"failure": {"reason": "timeout", "detail": "time budget exceeded before scan"}}
            try:
                if p["mode"] == "pr":
                    out = agents.call(
                        "scanner",
                        "scan_diff",
                        {
                            "scan_id": sid,
                            "language": "python",
                            "files": [{"path": f, "patch": p["patches"].get(f)} for f in p["group"]],
                        },
                    )
                else:
                    out = agents.call(
                        "scanner", "scan_files", {"scan_id": sid, "language": "python", "files": p["group"]}
                    )
            except Exception as e:  # noqa: BLE001
                span_error(span, e)
                f = failure_of(e, "scan")
                return {"failure": f, "errors": [f"scan: {f['detail']}"]}
            keep = ("files_scanned", "files_skipped", "tool_errors", "partial", "usage")
            return {"candidate_findings": out["candidate_findings"], "scan_parts": [{k: out.get(k) for k in keep}]}

    @guarded("validate_findings")
    def validate_findings(s: ScanState) -> dict:
        if s["mode"] == "pr" and over_token_budget(s, cfg):  # fail closed; full mode continues with partial=true
            return {
                "failure": {
                    "reason": "scan_failed",
                    "detail": f"token budget exceeded (MAX_TOKENS_PER_SCAN={cfg.max_tokens_per_scan})",
                },
                "errors": ["validate_findings: token budget exceeded"],
            }
        cands = s.get("candidate_findings") or []
        if not cands:
            return {"validated_findings": [], "suppressed": []}
        out = agents.call(
            "validator",
            "validate_findings",
            {"scan_id": s["scan_id"], "repository": s["repo"], "candidate_findings": cands},
        )
        return {
            "validated_findings": out["validated_findings"],
            "suppressed": out.get("suppressed", []),
            "rejected": out.get("rejected", []),
        }

    def report_input(s: ScanState, final: bool) -> dict:
        return {
            "scan_id": s["scan_id"],
            "repository": s["repo"],
            "ref": s.get("ref", ""),
            "commit": s.get("commit", ""),
            "mode": s["mode"],
            "validated_findings": s.get("validated_findings", []),
            "suppressed": s.get("suppressed", []),
            "scope": merge_scope(s, cfg),
            "models": {"chat": cfg.chat_deployment, "embed": cfg.embed_deployment},
            "gate": s.get("decision") if final else None,
            "validation": None,
            "final": final,
            "retry_defects": s.get("report_defects") or [],
        }

    @guarded("build_report")
    def build_report(s: ScanState) -> dict:
        retry = s.get("retry_count", 0) + (1 if s.get("report_defects") else 0)
        out = agents.call("report", "build_report", report_input(s, False))
        return {"report_draft": out["report"], "retry_count": retry}

    @guarded("validate_report")
    def validate_report(s: ScanState) -> dict:
        out = agents.call("report-validator", "validate_report", {"scan_id": s["scan_id"], "report": s["report_draft"]})
        return {
            "report_status": out["status"],
            "report_defects": out.get("defects", []),
            "report_checks": out.get("checks", []),
        }

    @guarded("decide_pr")
    def decide_pr(s: ScanState) -> dict:
        out = agents.call(
            "pr-gate",
            "decide_pr",
            {
                "scan_id": s["scan_id"],
                "validated_findings": s.get("validated_findings", []),
                "failure": None,
                "override": s.get("override"),
            },
        )
        return {"decision": out}

    @guarded("publish")
    def publish(s: ScanState) -> dict:
        inp = report_input(s, True)
        inp["validation"] = {"status": "approved", "checks": s.get("report_checks", []), "validated_at": now_iso()}
        links = agents.call("report", "build_report", inp)["links"]
        if s["mode"] == "pr":
            pr = s["pr"]
            pr_links = links
            if cfg.public_url and str((links or {}).get("html", "")).startswith(
                "file:"
            ):  # local backend: link to the UI
                pr_links = {**links, "html": f"{cfg.public_url.rstrip('/')}/#scan={s['scan_id']}"}
            blocking = set((s.get("decision") or {}).get("blocking_finding_ids", []))
            warn = set((s.get("decision") or {}).get("warning_finding_ids", []))
            agents.call(
                "pr-gate",
                "publish_result",
                {
                    "scan_id": s["scan_id"],
                    "repo": s["repo"],
                    "pr_number": pr["number"],
                    "head_sha": pr["head_sha"],
                    "check_run_id": pr.get("check_run_id"),
                    "decision": s["decision"],
                    "report_links": pr_links,
                    "findings": [f for f in s.get("validated_findings", []) if f["id"] in blocking | warn],
                },
            )
        return {"report_links": links}

    @guarded("human_review")
    def human_review(s: ScanState) -> dict:
        o = s.get("override") or {}
        if not (o.get("user") and str(o.get("reason", "")).strip()):
            return {}
        out = agents.call(
            "pr-gate",
            "decide_pr",
            {
                "scan_id": s["scan_id"],
                "validated_findings": s.get("validated_findings", []),
                "failure": None,
                "override": o,
            },
        )
        return {"decision": out}

    def fail(s: ScanState) -> dict:
        sid = s.get("scan_id")
        with (
            bind(scan_id=sid),
            get_tracer("codeguardian").start_as_current_span(
                "graph.fail", attributes={"cg.node": "fail", "cg.scan_id": str(sid or "")}
            ) as span,
        ):
            failure = s.get("failure")
            if not failure and s.get("report_status") == "defects":  # retries exhausted (route_after_report_check)
                codes = ", ".join(
                    f"{d['code']}({d.get('finding_id') or '-'})" for d in s.get("report_defects", [])[:10]
                )
                failure = {
                    "reason": "report_validation_failed",
                    "detail": f"report still invalid after retries: {codes}",
                }
            failure = failure or {"reason": "scan_failed", "detail": "unknown"}
            span_error(span, f"{failure['reason']}: {failure.get('detail', '')}")
            out: dict = {"failure": failure, "errors": [f"failed: {failure['reason']}: {failure.get('detail', '')}"]}
            pr = s.get("pr")
            if s.get("mode") == "pr" and pr:
                try:  # best effort: leave a failing check on the PR even if an agent is down
                    try:
                        decision = agents.call(
                            "pr-gate",
                            "decide_pr",
                            {"scan_id": s["scan_id"], "validated_findings": [], "failure": failure, "override": None},
                        )
                    except Exception:  # noqa: BLE001 - the gate is down: use the same policy function directly (fail closed)
                        decision = decide([], failure=failure).model_dump()
                    payload = {
                        "scan_id": s["scan_id"],
                        "repo": s["repo"],
                        "pr_number": pr["number"],
                        "head_sha": pr["head_sha"],
                        "check_run_id": pr.get("check_run_id"),
                        "decision": decision,
                        "findings": [],
                        "report_links": None,
                    }
                    try:
                        agents.call("pr-gate", "publish_result", payload)
                    except Exception:  # noqa: BLE001
                        tools.call(
                            "update_check_run",
                            repo=s["repo"],
                            check_run_id=pr["check_run_id"],
                            conclusion="failure",
                            title="CodeGuardian AI: Blocked",
                            summary="; ".join(decision["reasons"]),
                            annotations=[],
                        )
                    out["decision"] = decision
                except Exception as e:  # noqa: BLE001
                    out["errors"].append(f"could not publish failure to the PR: {type(e).__name__}: {e}")
            return out

    def to_fail_or(nxt: str) -> Callable[[ScanState], str]:
        return lambda s: "fail" if s.get("failure") else nxt

    g = StateGraph(ScanState)
    for name, fn in [
        ("prepare_repo", prepare_repo),
        ("scan", scan),
        ("validate_findings", validate_findings),
        ("build_report", build_report),
        ("validate_report", validate_report),
        ("decide_pr", decide_pr),
        ("publish", publish),
        ("human_review", human_review),
        ("fail", fail),
    ]:
        g.add_node(name, fn)
    g.add_edge(START, "prepare_repo")
    g.add_conditional_edges("prepare_repo", route_after_prepare)
    g.add_conditional_edges("scan", to_fail_or("validate_findings"), ["validate_findings", "fail"])
    g.add_conditional_edges("validate_findings", to_fail_or("build_report"), ["build_report", "fail"])
    g.add_conditional_edges("build_report", to_fail_or("validate_report"), ["validate_report", "fail"])
    g.add_conditional_edges(
        "validate_report", route_after_report_check, ["build_report", "decide_pr", "publish", "fail"]
    )
    g.add_conditional_edges("decide_pr", to_fail_or("publish"), ["publish", "fail"])
    g.add_conditional_edges("publish", route_after_publish, ["human_review", "fail", END])
    g.add_conditional_edges("human_review", route_after_human_review, ["publish", END])
    g.add_edge("fail", END)
    return g.compile(checkpointer=checkpointer, interrupt_before=["human_review"])
