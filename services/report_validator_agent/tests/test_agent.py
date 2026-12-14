import copy
import json

import pytest

from common.config import Settings
from common.llm import FakeLLM
from services.report_validator_agent import agent
from services.report_validator_agent.agent import Deps
from services.report_validator_agent.judge import FoundryJudge, JudgementResult, LLMJudge
from services.report_validator_agent.tests.helpers import clean_report, fake_repo, finding

BAD_FIX = {
    "defects": [
        {"finding_id": "CG-0001", "code": "JUDGEMENT_FIX", "detail": "fix does not parametrise"},
        {"finding_id": "CG-0001", "code": "PATH_NOT_FOUND", "detail": "model must not invent codes"},
    ]
}


def deps(llm):
    return Deps(tools=fake_repo(), judge=LLMJudge(llm))


def test_RVA_006_judgement_runs_only_when_mechanical_passes_and_only_judgement_codes():
    llm = FakeLLM([BAD_FIX])
    out = agent.run("validate_report", {"scan_id": "s", "report": clean_report()}, deps(llm))
    assert len(llm.calls) == 1 and out["status"] == "defects"
    assert [d["code"] for d in out["defects"]] == ["JUDGEMENT_FIX"]  # the invented PATH_NOT_FOUND was dropped
    assert "untrusted" in llm.calls[0]["system"] and "CG-0001" in llm.calls[0]["user"]
    # mechanical defect -> the LLM is never called
    llm2 = FakeLLM([BAD_FIX])
    broken = clean_report()
    broken["findings"][0]["file_path"] = "ghost.py"
    out2 = agent.run("validate_report", {"scan_id": "s", "report": broken}, deps(llm2))
    assert llm2.calls == [] and out2["status"] == "defects" and out2["defects"][0]["code"] == "PATH_NOT_FOUND"
    # at most 10 findings, highest severity first
    many = clean_report()
    many["findings"] = [
        finding(f"CG-{i:04d}", severity="info", category="code_smell", evidence=f"e{i}", start_line=3, end_line=3)
        for i in range(1, 15)
    ]
    many["findings"][12]["severity"] = "critical"
    llm3 = FakeLLM([{"defects": []}])
    sample_report = copy.deepcopy(many)
    for f in sample_report["findings"]:
        f["evidence"] = "q = \"SELECT * FROM users WHERE name = '%s'\" % name"
        f["fingerprint"] = f["id"]
    sample_report["summary"]["counts"] = {
        "by_severity": {"critical": 1, "major": 0, "minor": 0, "info": 13},
        "by_category": {"vulnerability": 0, "bug": 0, "code_smell": 14, "error": 0},
    }
    sample_report["findings"][12]["category"] = "code_smell"
    out3 = agent.run("validate_report", {"scan_id": "s", "report": sample_report}, deps(llm3))
    sent = json.loads(llm3.calls[0]["user"].split("<findings>")[1].split("</findings>")[0])
    assert out3["status"] == "approved" and len(sent) == 10 and sent[0]["id"] == "CG-0013"


def test_RVA_007_run_returns_exactly_the_contract_shape():
    out = agent.run("validate_report", {"scan_id": "s", "report": clean_report()}, deps(FakeLLM([{"defects": []}])))
    assert set(out) == {"status", "defects", "checks", "usage"} and out["status"] == "approved" and out["defects"] == []
    assert all(set(c) == {"name", "passed", "detail"} for c in out["checks"])
    assert set(out["usage"]) == {"prompt_tokens", "completion_tokens", "tool_calls"} and out["usage"]["tool_calls"] == 2
    with pytest.raises(ValueError):
        agent.run("nope", {"scan_id": "s", "report": {}}, deps(FakeLLM()))
    d = agent.run("validate_report", {"scan_id": "s", "report": clean_report()}, deps(FakeLLM([BAD_FIX])))["defects"][0]
    assert set(d) == {"code", "finding_id", "detail"}


def corrupted():
    r = copy.deepcopy(clean_report())
    r["findings"][1]["file_path"] = "app/does_not_exist.py"  # fake path
    r["summary"]["counts"]["by_severity"]["critical"] = 7  # wrong count
    return r


def test_RVA_008_clean_approved_corrupted_rejected():
    ok = agent.run("validate_report", {"scan_id": "s", "report": clean_report()}, deps(FakeLLM([{"defects": []}])))
    assert ok["status"] == "approved"
    bad = agent.run("validate_report", {"scan_id": "s", "report": corrupted()}, deps(FakeLLM([{"defects": []}])))
    assert bad["status"] == "defects" and {d["code"] for d in bad["defects"]} == {"PATH_NOT_FOUND", "COUNT_MISMATCH"}


class FakeFoundry:
    def __init__(self, text):
        self.text, self.calls = text, []

    def run(self, agent_id, prompt):
        self.calls.append((agent_id, prompt))
        return self.text


def test_FND_002_foundry_agent_is_used_when_agent_id_set_and_mechanical_still_local():
    fake = FakeFoundry("Here you go:\n" + json.dumps(BAD_FIX))
    cfg = Settings(foundry_agent_id="agent-123", foundry_project_endpoint="https://x")
    d = Deps(tools=fake_repo(), judge=FoundryJudge(cfg, client=fake))
    out = agent.run("validate_report", {"scan_id": "s", "report": clean_report()}, d)
    assert fake.calls and fake.calls[0][0] == "agent-123" and "SQL injection" in fake.calls[0][1]
    assert [x["code"] for x in out["defects"]] == ["JUDGEMENT_FIX"] and set(out) == {
        "status",
        "defects",
        "checks",
        "usage",
    }
    broken = clean_report()
    broken["findings"][0]["file_path"] = "ghost.py"
    fake2 = FakeFoundry(json.dumps({"defects": []}))
    out2 = agent.run(
        "validate_report",
        {"scan_id": "s", "report": broken},
        Deps(tools=fake_repo(), judge=FoundryJudge(cfg, client=fake2)),
    )
    assert (
        fake2.calls == [] and out2["defects"][0]["code"] == "PATH_NOT_FOUND"
    )  # mechanical checks ran locally, no Foundry call


def test_FND_003_without_agent_id_falls_back_to_llm_and_both_paths_agree(monkeypatch):
    monkeypatch.setattr(agent, "get_llm", lambda cfg: FakeLLM([JudgementResult.model_validate(BAD_FIX)]))
    monkeypatch.setattr(agent, "HttpToolClient", lambda urls, key: fake_repo())
    d = agent.build_deps(Settings(internal_api_key="k" * 12))
    assert isinstance(d.judge, LLMJudge)
    cfg = Settings(foundry_agent_id="agent-123")
    assert isinstance(agent.build_deps(cfg).judge, FoundryJudge)
    via_llm = agent.run("validate_report", {"scan_id": "s", "report": corrupted()}, deps(FakeLLM([BAD_FIX])))
    via_foundry = agent.run(
        "validate_report",
        {"scan_id": "s", "report": corrupted()},
        Deps(tools=fake_repo(), judge=FoundryJudge(cfg, client=FakeFoundry(json.dumps(BAD_FIX)))),
    )
    assert [x["code"] for x in via_llm["defects"]] == [x["code"] for x in via_foundry["defects"]]
    good_llm = agent.run("validate_report", {"scan_id": "s", "report": clean_report()}, deps(FakeLLM([BAD_FIX])))
    good_fnd = agent.run(
        "validate_report",
        {"scan_id": "s", "report": clean_report()},
        Deps(tools=fake_repo(), judge=FoundryJudge(cfg, client=FakeFoundry(json.dumps(BAD_FIX)))),
    )
    assert [x["code"] for x in good_llm["defects"]] == [x["code"] for x in good_fnd["defects"]] == ["JUDGEMENT_FIX"]
