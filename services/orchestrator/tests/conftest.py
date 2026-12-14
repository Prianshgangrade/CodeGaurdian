import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from langgraph.checkpoint.memory import MemorySaver

from common.config import Settings
from common.mcp_client import LocalToolClient
from common.models import Finding
from services.orchestrator.clients.agents import AgentError
from services.orchestrator.clients.inprocess import InProcessAgents
from services.orchestrator.graph import GraphDeps, build_graph


def finding(i="tmp-1", path="app/a.py", cat="vulnerability", sev="critical", fp=None):
    f = Finding(
        id=i,
        category=cat,
        severity=sev,
        title=f"t {i}",
        file_path=path,
        start_line=1,
        end_line=1,
        evidence="x = 1",
        explanation="e",
        suggested_fix="f",
        fingerprint=fp or f"fp-{i}-{path}",
        validated=False,
    )
    return f.model_dump(mode="json")


class FakeAgents:
    """handlers: {(agent, skill): fn(input) -> output}; pr-gate defaults to the real agent over fake github tools."""

    def __init__(self, tools, handlers=None):
        self.calls, self.h = [], handlers or {}
        # pr-gate is the real agent (via the sanctioned in-process client) over the fake GitHub tools
        self.gate = InProcessAgents(Settings(), deps={"pr-gate": SimpleNamespace(tools=tools)})

    def call(self, agent, skill, input):
        self.calls.append((agent, skill, input))
        if agent == "pr-gate" and (agent, skill) not in self.h:
            return self.gate.call(agent, skill, input)
        fn = self.h.get((agent, skill)) or getattr(self, f"_{agent.replace('-', '_')}_{skill}", None)
        if fn is None:
            raise AgentError("failed", agent, f"no fake for {skill}")
        out = fn(input)
        if isinstance(out, Exception):
            raise out
        return out

    def names(self):
        return [(a, s) for a, s, _ in self.calls]

    # defaults: the happy path
    def _scanner_scan_files(self, i):
        return {
            "candidate_findings": [finding(path=f, sev="critical") for f in i["files"][:1]],
            "files_scanned": i["files"],
            "files_skipped": [],
            "tool_errors": [],
            "partial": False,
            "usage": {"prompt_tokens": 5, "completion_tokens": 2, "tool_calls": 1},
        }

    def _scanner_scan_diff(self, i):
        return self._scanner_scan_files({**i, "files": [f["path"] for f in i["files"]]})

    def _validator_validate_findings(self, i):
        return {
            "validated_findings": [{**f, "validated": True, "confidence": 0.9} for f in i["candidate_findings"]],
            "rejected": [],
            "suppressed": [],
            "usage": {},
        }

    def _report_build_report(self, i):
        sev = {}
        for f in i["validated_findings"]:
            sev[f["severity"]] = sev.get(f["severity"], 0) + 1
        return {
            "report": {"schema": "report.v1", "summary": {"counts": sev}, "findings": i["validated_findings"]},
            "links": {"html": "file:///r/report.html", "pdf": "file:///r/report.pdf", "json": "file:///r/report.json"}
            if i["final"]
            else None,
        }

    def _report_validator_validate_report(self, i):
        return {
            "status": "approved",
            "defects": [],
            "checks": [{"name": "x", "passed": True, "detail": ""}],
            "usage": {},
        }


class Tools:
    """fake repo-mcp + github-mcp; `gh_calls` records what reached GitHub."""

    def __init__(self, py_files=("app/a.py", "app/b.py", "lib/c.py"), pr_files=None, neighbours=()):
        self.gh_calls, self.calls, self.check_fails = [], [], False
        self.py_files, self.neighbours = list(py_files), list(neighbours)
        self.pr_files = (
            pr_files if pr_files is not None else [{"path": "app/a.py", "status": "modified", "patch": "@@ -1 +1 @@"}]
        )

    def client(self):
        def gh(name, ret):
            def fn(**kw):
                if name == "create_check_run" and self.check_fails:
                    raise RuntimeError("github down")
                self.gh_calls.append((name, kw))
                return ret

            return fn

        def rec(name, fn):
            def w(**kw):
                self.calls.append((name, kw))
                return fn(**kw)

            return w

        return LocalToolClient(
            {
                "clone_repo": rec(
                    "clone_repo",
                    lambda **kw: {"scan_id": kw["scan_id"], "commit": "c0ffee", "ref": kw["ref"], "file_count": 3},
                ),
                "list_files": rec(
                    "list_files",
                    lambda **kw: {
                        "files": [{"path": p, "size": 10} for p in self.py_files],
                        "skipped": [],
                        "truncated": False,
                    },
                ),
                "get_pr_files": rec(
                    "get_pr_files",
                    lambda **kw: {
                        "files": self.pr_files,
                        "head_sha": "abc123",
                        "base_sha": "base1",
                        "head_clone_url": "https://github.com/o/r.git",
                        "base_ref": "main",
                    },
                ),
                "get_pr_diff": rec("get_pr_diff", lambda **kw: {"diff": "diff --git a/app/a.py", "truncated": False}),
                "search_code": rec(
                    "search_code",
                    lambda **kw: {
                        "matches": [{"path": p, "line": 1, "text": "import a"} for p in self.neighbours],
                        "truncated": False,
                    },
                ),
                "create_check_run": gh("create_check_run", {"check_run_id": 99}),
                "update_check_run": gh("update_check_run", {"check_run_id": 99, "annotations_posted": 1}),
                "submit_review": gh("submit_review", {"review_id": 5}),
                "post_comment": gh("post_comment", {"comment_id": 7}),
            }
        )


class Clock:
    def __init__(self):
        self.t = time.time()

    def __call__(self):
        return self.t


@pytest.fixture
def env():
    class E:
        pass

    e = E()
    e.cfg = Settings(max_neighbours=2)
    e.tools = Tools()
    e.clock = Clock()

    def make(handlers=None, tools=None):
        e.tools = tools or e.tools
        e.agents = FakeAgents(e.tools.client(), handlers)
        e.saver = MemorySaver()
        e.graph = build_graph(GraphDeps(cfg=e.cfg, agents=e.agents, tools=e.tools.client(), clock=e.clock), e.saver)
        return e.graph

    e.make = make

    def full_state(**kw):
        return {
            "scan_id": "s1",
            "repo": "o/r",
            "repo_url": "https://github.com/o/r",
            "ref": "main",
            "mode": "full",
            "retry_count": 0,
            "deadline": e.clock.t + 600,
            **kw,
        }

    def pr_state(**kw):
        return {
            "scan_id": "s2",
            "repo": "o/r",
            "ref": "feature",
            "mode": "pr",
            "retry_count": 0,
            "deadline": e.clock.t + 300,
            "pr": {
                "number": 12,
                "head_sha": "abc123",
                "check_run_id": 99,
                "head_clone_url": "https://github.com/o/r.git",
            },
            **kw,
        }

    e.full_state, e.pr_state = full_state, pr_state

    def api(tmp_path, handlers=None, tools=None, store=None, saver=None, **cfg_kw):
        from common.stores import LocalDocStore
        from services.orchestrator.app import create_orchestrator_app
        from services.orchestrator.service import OrchestratorService, SyncExecutor

        cfg = Settings(
            api_key="dev-key-123456",
            reviewer_key="rev-key-123456",
            internal_api_key="int-key-123456",
            webhook_secret="whsec-123456",
            work_dir=str(tmp_path),
            **cfg_kw,
        )
        e.tools = tools or Tools()
        e.agents = FakeAgents(e.tools.client(), handlers)
        deps = GraphDeps(cfg=cfg, agents=e.agents, tools=e.tools.client(), clock=e.clock)
        e.store = store or LocalDocStore(tmp_path / "codeguardian.db")  # same file get_store(cfg) opens for local mode
        e.svc = OrchestratorService(cfg, deps, e.store, saver or MemorySaver(), SyncExecutor())
        e.cfg = cfg
        e.client = TestClient(create_orchestrator_app(cfg, e.svc), raise_server_exceptions=False)
        return e.client

    e.api = api
    e.DEV, e.REV = {"X-API-Key": "dev-key-123456"}, {"X-API-Key": "rev-key-123456", "X-User": "alice"}
    e.cfgrun = lambda sid: {"configurable": {"thread_id": sid}}
    return e
