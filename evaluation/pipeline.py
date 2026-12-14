"""In-process pipeline for the evaluation runners (EVL-004/005/006, SCN-009, VAL-007).

Real agents and the real LangGraph graph, wired directly (no HTTP, no A2A): repo-mcp / analysis-mcp tool functions are
called in-process, GitHub is a recording fake, the LLM and the retriever are injected (AzureLLM + rag.retrieve for live
runs, FakeLLM + stub retriever for the offline dry tests).
"""

from __future__ import annotations

import json
import re
import shutil
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from langgraph.checkpoint.memory import MemorySaver

from common.config import Settings
from common.llm import LLM
from common.mcp_client import LocalToolClient
from common.memory import FeedbackMemory
from common.stores import LocalDocStore
from common.timeutil import now_iso
from mcp_servers.analysis_mcp import tools as analysis_tools
from mcp_servers.repo_mcp import server as repo_server
from mcp_servers.repo_mcp.tools import META_FILE, scan_root
from services.orchestrator.clients.agents import AgentError
from services.orchestrator.graph import GraphDeps, build_graph
from services.pr_gate_agent import agent as gate_agent
from services.report_agent import agent as report_agent
from services.report_agent.store import LocalReportStore
from services.report_validator_agent import agent as rva_agent
from services.report_validator_agent.judge import LLMJudge
from services.scanner_agent import agent as scanner_agent
from services.validator_agent import agent as validator_agent

HERE = Path(__file__).resolve().parent
SEEDED_REPO = HERE / "seeded_repo"
ANALYSIS_TOOLS = ["run_semgrep", "run_bandit", "run_dependency_audit", "run_secret_scan", "run_linter"]
_TOOL = {"run_semgrep": "semgrep", "run_bandit": "bandit", "run_dependency_audit": "pip-audit",
         "run_secret_scan": "gitleaks", "run_linter": "ruff"}  # fmt: skip

Retriever = Callable[..., list[dict]]


def no_retrieval(query: str, language: str | None = "python", k: int = 5) -> list[dict]:
    return []


def live_retriever(k: int | None = None, cfg: Settings | None = None) -> Retriever:
    """Real RAG (rag.retrieve) with a fixed k; keyword-only inside rag when embeddings are unavailable."""
    from rag.retrieve import retrieve

    def fn(query: str, language: str | None = "python", kk: int = 5) -> list[dict]:
        return retrieve(query, language, k or kk, cfg=cfg)

    return fn


def eval_settings(work_dir: str | Path, base: Settings | None = None, **overrides: Any) -> Settings:
    data = (base or Settings()).model_dump()
    data.update(work_dir=str(work_dir), allow_local_clone=True, report_backend="local", store_backend="local",
                rag_backend="local", **overrides)  # fmt: skip
    return Settings(**data)


def copy_tree(src: Path, dst: Path) -> int:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    return sum(1 for p in dst.rglob("*") if p.is_file())


def make_local_clone(cfg: Settings, sources: dict[str, Path]) -> Callable[..., dict]:
    """clone_repo replacement: copies the local folder `sources[repo_url]` into the scan workspace (no git needed)."""

    def clone_repo(repo_url: str, ref: str, scan_id: str) -> dict:
        root = scan_root(cfg, scan_id)
        n = copy_tree(sources[repo_url], root)
        (root / META_FILE).write_text(json.dumps({"repo_url": repo_url, "ref": ref, "commit": "local", "cloned_at": now_iso()}),
                                      encoding="utf-8")  # fmt: skip
        return {"scan_id": scan_id, "commit": "local", "ref": ref, "file_count": n}

    return clone_repo


@dataclass
class FakeGitHub:
    """Recording github-mcp for PR cases. `pr_files[(repo, n)]` = get_pr_files result, `diffs` likewise."""

    pr_files: dict = field(default_factory=dict)
    diffs: dict = field(default_factory=dict)
    calls: list[tuple[str, dict]] = field(default_factory=list)

    def handlers(self) -> dict[str, Callable[..., dict]]:
        def rec(name: str, ret: Callable[..., dict] | dict):
            def fn(**kw):
                self.calls.append((name, kw))
                return ret(**kw) if callable(ret) else ret

            return fn

        return {
            "get_pr_files": rec("get_pr_files", lambda repo, pr_number: self.pr_files[(repo, pr_number)]),
            "get_pr_diff": rec("get_pr_diff", lambda repo, pr_number: self.diffs[(repo, pr_number)]),
            "create_check_run": rec("create_check_run", {"check_run_id": 1}),
            "update_check_run": rec("update_check_run", lambda **kw: {"check_run_id": kw["check_run_id"], "annotations_posted": len(kw.get("annotations") or [])}),
            "submit_review": rec("submit_review", {"review_id": 1}),
            "post_comment": rec("post_comment", {"comment_id": 1}),
        }  # fmt: skip

    def last(self, name: str) -> dict | None:
        hits = [kw for n, kw in self.calls if n == name]
        return hits[-1] if hits else None


def local_tools(cfg: Settings, sources: dict[str, Path], github: FakeGitHub | None = None) -> LocalToolClient:
    handlers = repo_server.handlers(cfg)
    handlers["clone_repo"] = make_local_clone(cfg, sources)
    for name, tool in _TOOL.items():
        handlers[name] = (
            lambda t: lambda scan_id, paths=None: analysis_tools.run_tool(t, cfg.work_dir, scan_id, paths)
        )(tool)
    if github:
        handlers.update(github.handlers())
    return LocalToolClient(handlers)


class DirectAgents:
    """AgentClient over already-built agent deps (what InProcessAgents does, minus build_deps/HTTP)."""

    def __init__(self, deps: dict[str, tuple[Any, Any]]):
        self.deps = deps
        self.calls: list[tuple[str, str]] = []

    def call(self, agent: str, skill: str, input: dict) -> dict:  # noqa: A002
        self.calls.append((agent, skill))
        mod, deps = self.deps[agent]
        try:
            return mod.run(skill, input, deps)
        except AgentError:
            raise
        except Exception as e:  # noqa: BLE001
            raise AgentError("failed", agent, f"{type(e).__name__}: {e}") from e


@dataclass
class Pipeline:
    cfg: Settings
    tools: LocalToolClient
    agents: DirectAgents
    graph: Any
    scanner_deps: Any
    validator_deps: Any


def build_pipeline(cfg: Settings, llm: LLM, retrieve: Retriever, sources: dict[str, Path],
                   github: FakeGitHub | None = None, clock: Callable[[], float] | None = None) -> Pipeline:  # fmt: skip
    tools = local_tools(cfg, sources, github)
    store = LocalDocStore(Path(cfg.work_dir) / f"eval-{uuid.uuid4().hex[:8]}.db")  # fresh memory per pipeline
    sdeps = scanner_agent.ScannerDeps(tools, llm, retrieve, cfg)
    vdeps = validator_agent.ValidatorDeps(tools, llm, retrieve, FeedbackMemory(store), cfg)
    agents = DirectAgents({
        "scanner": (scanner_agent, sdeps),
        "validator": (validator_agent, vdeps),
        "report": (report_agent, report_agent.Deps(store=store, reports=LocalReportStore(Path(cfg.work_dir) / "reports"))),
        "report-validator": (rva_agent, rva_agent.Deps(tools=tools, judge=LLMJudge(llm))),
        "pr-gate": (gate_agent, gate_agent.Deps(tools=tools)),
    })  # fmt: skip
    kw = {"clock": clock} if clock else {}
    graph = build_graph(GraphDeps(cfg=cfg, agents=agents, tools=tools, **kw), MemorySaver())
    return Pipeline(cfg, tools, agents, graph, sdeps, vdeps)


def full_scan(p: Pipeline, repo_dir: Path, name: str = "o/seeded", ref: str = "main") -> dict:
    """Run one full-mode scan; returns the final graph state (report_draft, validated_findings, failure, ...)."""
    sid = str(uuid.uuid4())
    state = {"scan_id": sid, "repo": name, "repo_url": str(repo_dir), "ref": ref, "mode": "full", "retry_count": 0,
             "deadline": 1e18}  # fmt: skip
    return p.graph.invoke(state, {"configurable": {"thread_id": sid}})


def split_patch(patch: str) -> dict[str, str]:
    """{path: per-file unified diff text} from one multi-file `diff --git` patch."""
    out: dict[str, str] = {}
    marker = r"(?m)^(?=diff --git )" if "diff --git " in patch else r"(?m)^(?=--- )"
    for chunk in re.split(marker, patch):
        m = re.search(r"^\+\+\+ b/(.+)$", chunk, re.M) or re.search(r"^diff --git a/\S+ b/(.+)$", chunk, re.M)
        if m:
            out[m.group(1).strip()] = chunk
    return out


def pr_case_sources(base: Path, case: Path, tmp: Path) -> Path:
    """pr_base + the case's `files/` overlay = the PR head tree."""
    head = tmp / f"head-{case.name}"
    copy_tree(base, head)
    overlay = case / "files"
    if overlay.exists():
        shutil.copytree(overlay, head, dirs_exist_ok=True)
    return head


def run_pr_case(cfg: Settings, llm: LLM, retrieve: Retriever, base: Path, case: Path, tmp: Path) -> dict:
    """One PR case through the pr-mode graph with a fake GitHub. Returns {name, expected, decision, ok, state}."""
    meta = json.loads((case / "case.json").read_text(encoding="utf-8"))
    head = pr_case_sources(base, case, tmp)
    patch = (case / "diff.patch").read_text(encoding="utf-8") if (case / "diff.patch").exists() else ""
    per_file = split_patch(patch)
    repo, num = "o/pr-eval", int(case.name)
    gh = FakeGitHub(
        pr_files={(repo, num): {"files": [{"path": f, "status": "modified", "additions": 1, "deletions": 0, "patch": per_file.get(f)}
                                          for f in meta["changed_files"]],
                                "head_sha": "a" * 40, "base_sha": "b" * 40, "head_clone_url": str(head), "base_ref": "main"}},
        diffs={(repo, num): {"diff": patch, "truncated": False}},
    )  # fmt: skip
    p = build_pipeline(cfg, llm, retrieve, {str(head): head}, gh)
    sid = str(uuid.uuid4())
    state = {"scan_id": sid, "repo": repo, "ref": "feature", "mode": "pr", "retry_count": 0, "deadline": 1e18,
             "pr": {"number": num, "head_sha": "a" * 40, "head_clone_url": str(head), "check_run_id": 1}}  # fmt: skip
    out = p.graph.invoke(state, {"configurable": {"thread_id": sid}})
    decision = (out.get("decision") or {}).get("decision")
    return {"name": meta["name"], "case": case.name, "expected": meta["expected_decision"], "decision": decision,
            "ok": decision == meta["expected_decision"], "failure": out.get("failure"), "github": gh}  # fmt: skip
