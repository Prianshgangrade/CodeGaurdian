"""Fixtures: all five agents served over real HTTP (uvicorn threads) with fake dependencies."""

from __future__ import annotations

import contextlib
import copy

import pytest

from common.config import Settings
from common.llm import FakeLLM
from common.mcp_client import LocalToolClient
from common.memory import FeedbackMemory
from common.stores import LocalDocStore
from common.testing import serve
from services.orchestrator.clients.a2a import A2AAgents
from services.pr_gate_agent import a2a_server as gate_server
from services.pr_gate_agent import agent as gate_agent
from services.report_agent import a2a_server as report_server
from services.report_agent import agent as report_agent
from services.report_agent.store import LocalReportStore
from services.report_validator_agent import a2a_server as rv_server
from services.report_validator_agent import agent as rv_agent
from services.report_validator_agent.judge import LLMJudge
from services.report_validator_agent.tests.helpers import fake_repo
from services.scanner_agent import a2a_server as scanner_server
from services.scanner_agent import agent as scanner_agent
from services.scanner_agent.schemas import LLMFinding
from services.scanner_agent.tests.conftest import SQL_EVIDENCE, SQL_FILE, make_tools
from services.validator_agent import a2a_server as validator_server
from services.validator_agent import agent as validator_agent
from services.validator_agent.schemas import Verdict
from services.validator_agent.tests.conftest import candidate, code_file
from services.validator_agent.tests.conftest import make_tools as validator_tools
from tests.a2a.helpers import KEY

NAMES = ["scanner", "validator", "report", "report-validator", "pr-gate"]


def cfg_for(**kw) -> Settings:
    return Settings(**{"internal_api_key": KEY, "a2a_timeout_seconds": 5, "a2a_retries": 1, **kw})


class Recorder:
    """Fake github-mcp tools for pr-gate."""

    def __init__(self):
        self.calls = []

    def client(self):
        def rec(name, ret):
            def fn(**kw):
                self.calls.append((name, kw))
                return ret

            return fn

        return LocalToolClient(
            {
                "update_check_run": rec("update_check_run", {"check_run_id": 99, "annotations_posted": 0}),
                "submit_review": rec("submit_review", {"review_id": 5}),
                "post_comment": rec("post_comment", {"comment_id": 7}),
            }
        )


def llm_finding():
    return LLMFinding(category="vulnerability", severity="critical", title="SQL injection", start_line=5, end_line=5,
                      evidence=SQL_EVIDENCE, explanation="string-formatted query", cwe="CWE-89",
                      owasp="A03:2021 Injection", suggested_fix="parameterise")  # fmt: skip


@pytest.fixture
def stack(tmp_path):
    """name -> {url, deps, module}; plus the recorder for pr-gate."""
    cfg = cfg_for(work_dir=str(tmp_path))
    rec = Recorder()
    scanner_deps = scanner_agent.ScannerDeps(
        make_tools({"app/db.py": SQL_FILE}),
        FakeLLM(lambda s, u, sc: sc(findings=[llm_finding()])),
        lambda q, lang="python", k=5: [],
        cfg,
    )
    validator_deps = validator_agent.ValidatorDeps(
        validator_tools({"app/db.py": code_file()}),
        FakeLLM(lambda s, u, sc: sc(**Verdict(is_real=True, reachable=True, mitigated=False, severity="critical",
                                              confidence=0.9, justification="reaches the query").model_dump())),
        lambda q, lang="python", k=4: [],
        FeedbackMemory(LocalDocStore(tmp_path / "fb.db")),
        cfg,
    )  # fmt: skip
    report_deps = report_agent.Deps(
        store=LocalDocStore(tmp_path / "r.db"), reports=LocalReportStore(tmp_path / "reports")
    )
    rv_deps = rv_agent.Deps(tools=fake_repo(), judge=LLMJudge(FakeLLM(lambda s, u, sc: sc(defects=[]))))
    gate_deps = gate_agent.Deps(tools=rec.client())
    apps = {
        "scanner": (scanner_server, scanner_deps),
        "validator": (validator_server, validator_deps),
        "report": (report_server, report_deps),
        "report-validator": (rv_server, rv_deps),
        "pr-gate": (gate_server, gate_deps),
    }
    agents = {
        "scanner": scanner_agent,
        "validator": validator_agent,
        "report": report_agent,
        "report-validator": rv_agent,
        "pr-gate": gate_agent,
    }
    with contextlib.ExitStack() as stk:
        out = {"recorder": rec, "cfg": cfg}
        for name, (mod, deps) in apps.items():
            url = stk.enter_context(serve(mod.create_app(cfg, deps)))
            out[name] = {"url": url, "deps": deps, "agent": agents[name]}
        out["urls"] = {n: out[n]["url"] for n in NAMES}
        out["client"] = A2AAgents(cfg, out["urls"])
        yield out


def scan_input(**kw):
    return {"scan_id": "11111111-1111-4111-8111-111111111111", "files": ["app/db.py"], "language": "python", **kw}


def validate_input(**kw):
    return {
        "scan_id": "11111111-1111-4111-8111-111111111111",
        "repository": "o/r",
        "candidate_findings": [candidate()],
        **kw,
    }


def report_input(**kw):
    from services.report_agent.tests.helpers import F, make_input

    return copy.deepcopy(make_input([F("tmp-1"), F("tmp-2", "code_smell", "info", line=5, ev="x")], **kw))


def rv_input():
    from services.report_validator_agent.tests.helpers import clean_report

    return {"scan_id": "scan-1", "report": clean_report()}


def gate_input(findings=None, failure=None):
    from services.report_agent.tests.helpers import F

    return {
        "scan_id": "s",
        "validated_findings": findings if findings is not None else [F("CG-0001")],
        "failure": failure,
        "override": None,
    }
