from __future__ import annotations

import copy
import json

from common.models import Category, Finding, Severity
from mcp_servers.analysis_mcp.normalisers import bandit, gitleaks, pip_audit, ruff, semgrep


def _valid(findings):
    for f in findings:
        assert isinstance(f, Finding)
        Finding.model_validate(f.model_dump(mode="json"))
    return findings


def _no_raw_secret(findings, RAW_SECRETS):
    blob = json.dumps([f.model_dump(mode="json") for f in findings])
    assert not [s for s in RAW_SECRETS if s in blob]


def test_ANA_002_bandit_normaliser(work, sample, raw_secrets):
    fs = _valid(bandit.normalise(sample("bandit"), work / "proj"))
    sqli = next(f for f in fs if f.rule_id == "B608")
    assert (sqli.category, sqli.severity, sqli.cwe) == (Category.VULNERABILITY, Severity.CRITICAL, "CWE-89")
    assert sqli.file_path == "app/db.py" and sqli.start_line == 7 and "SELECT" in sqli.evidence
    secrets = [f for f in fs if f.rule_id in ("B105", "B106", "B107")]
    assert secrets and all("***" in f.evidence for f in secrets)  # flagged literal is masked
    _no_raw_secret(fs, raw_secrets)


def test_ANA_003_semgrep_normaliser(work, sample, raw_secrets):
    fs = _valid(semgrep.normalise(sample("semgrep"), work / "proj"))
    assert len(fs) == 1
    f = fs[0]
    assert f.category == Category.VULNERABILITY and f.severity == Severity.CRITICAL  # CWE-89 floor
    assert f.cwe == "CWE-89" and f.owasp == "A03:2021 Injection" and f.rule_id == "cg.python.sql-injection"
    assert f.file_path == "app/db.py" and "execute" in f.evidence or "SELECT" in f.evidence
    raw = copy.deepcopy(sample("semgrep"))  # non-security metadata -> bug category
    raw["results"][0]["extra"]["metadata"]["category"] = "correctness"
    assert semgrep.normalise(raw, work / "proj")[0].category == Category.BUG


def test_ANA_004_pip_audit_normaliser(work, sample, raw_secrets):
    fs = _valid(pip_audit.normalise(sample("pip_audit"), work / "proj", "requirements.txt"))
    assert fs
    lines = (work / "proj" / "requirements.txt").read_text().splitlines()
    for f in fs:
        assert f.file_path == "requirements.txt" and f.category == Category.VULNERABILITY
        assert f.evidence.strip() == lines[f.start_line - 1].strip()
        assert f.rule_id and f.rule_id.split("-")[0] in ("PYSEC", "GHSA", "CVE", "OSV")
    flask = [f for f in fs if f.evidence.startswith("flask")]
    assert flask and all(f.severity == Severity.MAJOR for f in flask)  # a fix version exists
    raw = copy.deepcopy(sample("pip_audit"))
    for d in raw["dependencies"]:
        for v in d["vulns"]:
            v["fix_versions"] = []
    assert {f.severity for f in pip_audit.normalise(raw, work / "proj", "requirements.txt")} == {Severity.MINOR}


def test_ANA_005_gitleaks_normaliser(work, sample, raw_secrets):
    raw = sample("gitleaks")
    assert any(s in json.dumps(raw) for s in raw_secrets)  # the sample really contains raw secrets
    fs = _valid(gitleaks.normalise(raw, work / "proj"))
    assert fs and all(f.severity == Severity.CRITICAL and f.cwe == "CWE-798" for f in fs)
    assert all("***" in f.evidence for f in fs)
    _no_raw_secret(fs, raw_secrets)


def test_ANA_006_ruff_normaliser(work, sample, raw_secrets):
    raw = sample("ruff")
    fs = _valid(ruff.normalise(raw, work / "proj"))
    assert len(fs) == 1 and fs[0].rule_id == "F401"
    assert (fs[0].category, fs[0].severity) == (Category.CODE_SMELL, Severity.INFO)
    bad = copy.deepcopy(raw)
    bad.append(
        {**raw[0], "code": "F821", "location": {"row": 999, "column": 1}, "end_location": {"row": 999, "column": 2}}
    )
    bad.append({**raw[0], "code": "B006", "location": {"row": 7, "column": 1}, "end_location": {"row": 7, "column": 5}})
    bad.append({**raw[0], "code": None, "location": {"row": 7, "column": 1}, "end_location": {"row": 7, "column": 5}})
    out = {f.rule_id: f for f in ruff.normalise(bad, work / "proj")}
    assert "F821" not in out  # outside the file range -> dropped
    assert (out["B006"].category, out["B006"].severity) == (Category.BUG, Severity.MINOR)
    assert (out["E999"].category, out["E999"].severity) == (Category.ERROR, Severity.MAJOR)
