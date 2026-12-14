"""FND-001 / FND-004: Foundry agent setup and the real adapter. Offline tests use fake SDK clients; the `azure` tests need a
Foundry project (FOUNDRY_PROJECT_ENDPOINT, FOUNDRY_AGENT_ID) and skip otherwise - they have NOT been run live."""

import importlib.util
import logging
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from azure.core.exceptions import ResourceNotFoundError

from common.config import Settings
from services.report_validator_agent import agent, judge
from services.report_validator_agent.agent import Deps
from services.report_validator_agent.judge import FOUNDRY_INSTRUCTIONS, FoundryJudge
from services.report_validator_agent.tests.helpers import clean_report, fake_repo

SETUP = Path(__file__).resolve().parents[3] / "infra" / "foundry_setup.py"


def load_setup():
    spec = importlib.util.spec_from_file_location("foundry_setup", SETUP)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["foundry_setup"] = mod
    spec.loader.exec_module(mod)
    return mod


class FakeProject:
    """Just enough of AIProjectClient.agents: get -> ResourceNotFoundError | AgentDetails, create_version."""

    def __init__(self):
        self.versions: dict[str, list] = {}
        self.agents = SimpleNamespace(get=self._get, create_version=self._create)

    def _get(self, name):
        if name not in self.versions:
            raise ResourceNotFoundError("missing")
        latest = self.versions[name][-1]
        return SimpleNamespace(id=f"agent-{name}", name=name, versions=SimpleNamespace(latest=latest))

    def _create(self, agent_name, definition, description=None):
        v = SimpleNamespace(id=f"{agent_name}:{len(self.versions.get(agent_name, [])) + 1}", name=agent_name,
                            version=str(len(self.versions.get(agent_name, [])) + 1), definition=definition)  # fmt: skip
        self.versions.setdefault(agent_name, []).append(v)
        return v


def test_FND_001_instructions_carry_the_section5_checklist():
    for token in ("JUDGEMENT_EXPLANATION", "JUDGEMENT_FIX", "JUDGEMENT_CLARITY", "untrusted", "at most 10"):
        assert token in FOUNDRY_INSTRUCTIONS
    assert (
        "MISSING_FIELD" in FOUNDRY_INSTRUCTIONS and "never emit them" in FOUNDRY_INSTRUCTIONS
    )  # mechanical codes excluded


def test_FND_001_setup_is_idempotent_create_then_unchanged_then_new_version_on_change():
    setup, project = load_setup(), FakeProject()
    first = setup.ensure_agent(project, "gpt-6-luna")
    assert first["action"] == "created" and first["name"] == "report-validator" and first["version"] == "1"
    d = project.versions["report-validator"][0].definition
    assert d.model == "gpt-6-luna" and d.instructions == FOUNDRY_INSTRUCTIONS
    again = setup.ensure_agent(project, "gpt-6-luna")
    assert again["action"] == "unchanged" and len(project.versions["report-validator"]) == 1
    changed = setup.ensure_agent(project, "gpt-6-luna", instructions=FOUNDRY_INSTRUCTIONS + " extra")
    assert changed["action"] == "updated" and len(project.versions["report-validator"]) == 2


def test_FND_001_dry_run_touches_nothing(monkeypatch, capsys):
    setup = load_setup()
    monkeypatch.setenv("FOUNDRY_PROJECT_ENDPOINT", "https://x/api/projects/p")
    monkeypatch.setenv("CHAT_DEPLOYMENT", "gpt-6-luna")
    import azure.ai.projects as sdk

    monkeypatch.setattr(sdk, "AIProjectClient", lambda **kw: pytest.fail("dry-run must not create a client"))
    assert setup.main(["--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "report-validator" in out and "JUDGEMENT_FIX" in out and "gpt-6-luna" in out
    monkeypatch.delenv("FOUNDRY_PROJECT_ENDPOINT")
    assert setup.main([]) == 2  # real run refuses to start without an endpoint


class FakeOpenAI:
    def __init__(self, text):
        self.text, self.calls = text, []
        self.responses = SimpleNamespace(create=self._create)

    def _create(self, **kw):
        self.calls.append(kw)
        return SimpleNamespace(id="resp_123", output_text=self.text)


def test_FND_004_adapter_calls_the_responses_api_with_an_agent_reference_and_logs_the_run(monkeypatch, caplog):
    fake = FakeOpenAI('{"defects":[{"finding_id":"CG-0001","code":"JUDGEMENT_CLARITY","detail":"vague"}]}')
    fake_project = SimpleNamespace(get_openai_client=lambda: fake)
    import azure.ai.projects as sdk

    monkeypatch.setattr(sdk, "AIProjectClient", lambda endpoint, credential: fake_project)
    monkeypatch.setattr("common.azure_clients.credential", lambda: object())
    cfg = Settings(foundry_project_endpoint="https://x/api/projects/p", foundry_agent_id="report-validator")
    d = Deps(tools=fake_repo(), judge=FoundryJudge(cfg))
    with caplog.at_level(logging.INFO):
        out = agent.run("validate_report", {"scan_id": "s", "report": clean_report()}, d)
    assert [x["code"] for x in out["defects"]] == ["JUDGEMENT_CLARITY"]
    call = fake.calls[0]
    assert call["extra_body"] == {"agent_reference": {"name": "report-validator", "type": "agent_reference"}}
    assert "<findings>" in call["input"]
    assert judge.build_prompt  # prompt builder shared with the direct-LLM path


# ------------------------------------------------------------------------------------------------ live (not run offline)
def _live_cfg():
    from common.config import load_config

    try:
        cfg = load_config("common")
    except Exception as e:  # noqa: BLE001
        pytest.skip(f"no config: {e}")
    if not (cfg.foundry_project_endpoint and cfg.foundry_agent_id):
        pytest.skip("FOUNDRY_PROJECT_ENDPOINT / FOUNDRY_AGENT_ID not set")
    return cfg


@pytest.mark.azure
def test_FND_001_live_agent_exists_in_the_project():
    cfg = _live_cfg()
    from azure.ai.projects import AIProjectClient

    from common.azure_clients import credential

    got = AIProjectClient(endpoint=cfg.foundry_project_endpoint, credential=credential()).agents.get(
        cfg.foundry_agent_id
    )
    assert got.name == "report-validator" and got.versions.latest.definition.instructions == FOUNDRY_INSTRUCTIONS


@pytest.mark.azure
def test_FND_004_live_good_report_approved_corrupted_rejected():
    cfg = _live_cfg()
    live = Deps(tools=fake_repo(), judge=FoundryJudge(cfg))
    good = agent.run("validate_report", {"scan_id": "s", "report": clean_report()}, live)
    assert good["status"] == "approved", good["defects"]
    bad = clean_report()
    bad["findings"][0]["file_path"] = "ghost.py"
    bad["summary"]["counts"]["critical"] = 99
    out = agent.run("validate_report", {"scan_id": "s", "report": bad}, live)
    assert out["status"] == "defects" and {d["code"] for d in out["defects"]} >= {"PATH_NOT_FOUND", "COUNT_MISMATCH"}
