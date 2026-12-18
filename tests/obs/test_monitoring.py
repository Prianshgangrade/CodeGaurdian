"""D20 monitoring stack: Prometheus metrics (common/metrics.py), the orchestrator wiring, and the static wiring of the
Prometheus + Grafana containers. No Docker engine needed. Proposed feature ids MON-001..003 (see harness/progress.md)."""

import json
import re
import socket
from pathlib import Path

import httpx
import yaml
from prometheus_client import generate_latest

from common.metrics import SEVERITIES, Metrics, route_label, serve_metrics
from services.orchestrator.tests.conftest import env  # noqa: F401  (pytest fixture)

ROOT = Path(__file__).resolve().parents[2]
MON = ROOT / "infra" / "monitoring"


def value(m: Metrics, name: str, **labels) -> float | None:
    return m.registry.get_sample_value(name, labels)


# ------------------------------------------------------------------------------------------ MON-001 metrics module
def test_MON_001_record_scan_updates_every_series():
    m = Metrics()
    m.record_scan(
        "pr",
        "completed",
        4200,
        {"prompt_tokens": 900, "completion_tokens": 100, "tool_calls": 7},
        {"critical": 2, "major": 0, "minor": 1, "info": 0},
        "BLOCK",
        candidates=5,
        rejected=2,
    )
    assert value(m, "codeguardian_scans_total", mode="pr", status="completed") == 1
    assert value(m, "codeguardian_scan_duration_seconds_sum", mode="pr") == 4.2
    assert value(m, "codeguardian_findings_total", severity="critical") == 2
    assert value(m, "codeguardian_findings_total", severity="major") == 0
    assert value(m, "codeguardian_gate_decisions_total", decision="BLOCK") == 1
    assert value(m, "codeguardian_llm_tokens_total", kind="prompt") == 900
    assert value(m, "codeguardian_llm_tokens_total", kind="completion") == 100
    assert value(m, "codeguardian_tool_calls_total") == 7
    assert value(m, "codeguardian_validator_candidates_total") == 5
    assert value(m, "codeguardian_validator_rejected_total") == 2


def test_MON_001_series_exist_at_zero_before_the_first_scan_and_a_full_scan_has_no_gate_decision():
    m = Metrics()
    for sev in SEVERITIES:
        assert value(m, "codeguardian_findings_total", severity=sev) == 0
    assert value(m, "codeguardian_scans_total", mode="full", status="failed") == 0
    m.record_scan("full", "completed", 10, {}, {"critical": 0}, None)
    assert value(m, "codeguardian_gate_decisions_total", decision="BLOCK") == 0
    assert value(m, "codeguardian_scans_total", mode="full", status="completed") == 1


def test_MON_001_labels_are_low_cardinality_route_templates_never_ids():
    class R:
        path = "/scans/{scan_id}"

    assert route_label({"route": R()}) == "/scans/{scan_id}"
    assert route_label({}) == "unmatched"
    text = generate_latest(Metrics().registry).decode()
    assert "scan_id" not in text and "repository" not in text


def test_MON_001_serve_metrics_exposes_the_registry_on_its_own_port_and_zero_disables_it():
    assert serve_metrics(0) is False
    m = Metrics()
    m.record_scan("full", "completed", 1000, {}, {})
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    assert serve_metrics(port, m) is True
    body = httpx.get(f"http://127.0.0.1:{port}/metrics", timeout=5).text
    assert 'codeguardian_scans_total{mode="full",status="completed"} 1.0' in body


def test_MON_001_metrics_port_is_a_setting_and_defaults_to_9100():
    from common.config import Settings

    assert Settings.model_fields["metrics_port"].default == 9100
    assert "METRICS_PORT=9100" in (ROOT / ".env.example").read_text(encoding="utf-8")


# ------------------------------------------------------------------------------------------ MON-002 orchestrator wiring
def test_MON_002_a_finished_scan_is_recorded_and_the_gauge_returns_to_zero(env, tmp_path):  # noqa: F811
    c = env.api(tmp_path)
    env.svc.metrics = m = Metrics()
    sid = c.post("/scans", json={"repo_url": "https://github.com/o/r"}, headers=env.DEV).json()["scan_id"]
    assert sid
    assert value(m, "codeguardian_scans_total", mode="full", status="completed") == 1
    assert value(m, "codeguardian_findings_total", severity="critical") >= 1
    assert value(m, "codeguardian_llm_tokens_total", kind="prompt") > 0
    assert value(m, "codeguardian_scans_active") == 0


def test_MON_002_a_crashed_run_counts_as_a_failed_scan_and_still_releases_the_gauge(env, tmp_path):  # noqa: F811
    class Boom:
        def invoke(self, *a, **k):
            raise RuntimeError("boom")

    c = env.api(tmp_path)
    env.svc.metrics = m = Metrics()
    env.svc.graph = Boom()
    sid = c.post("/scans", json={"repo_url": "https://github.com/o/r"}, headers=env.DEV).json()["scan_id"]
    assert env.svc.view(sid)["status"] == "failed"
    assert value(m, "codeguardian_scans_total", mode="full", status="failed") == 1
    assert value(m, "codeguardian_scans_active") == 0


def test_MON_002_http_requests_are_counted_by_route_template_and_status(env, tmp_path):  # noqa: F811
    c = env.api(tmp_path)
    env.svc.metrics = m = Metrics()
    assert c.get("/health").status_code == 200
    assert c.get("/scans/00000000-0000-4000-8000-000000000000", headers=env.DEV).status_code == 404
    assert c.get("/scans", headers={"X-API-Key": "wrong"}).status_code == 401
    assert c.get("/no/such/page").status_code == 404
    assert value(m, "codeguardian_http_requests_total", method="GET", route="/health", status="200") == 1
    assert value(m, "codeguardian_http_requests_total", method="GET", route="/scans/{scan_id}", status="404") == 1
    assert value(m, "codeguardian_http_requests_total", method="GET", route="/scans", status="401") == 1
    assert value(m, "codeguardian_http_requests_total", method="GET", route="unmatched", status="404") == 1
    assert "00000000-0000" not in generate_latest(m.registry).decode()


def test_MON_002_metrics_are_not_part_of_the_public_api(env, tmp_path):  # noqa: F811
    c = env.api(tmp_path)
    assert c.get("/metrics").status_code == 404  # served on the internal METRICS_PORT only


# ------------------------------------------------------------------------------------------ MON-003 containers + dashboards
MON_COMPOSE = yaml.safe_load((ROOT / "docker-compose.monitoring.yml").read_text(encoding="utf-8"))
MAIN_COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
MSVC = MON_COMPOSE["services"]


def dashboards() -> dict[str, dict]:
    return {p.name: json.loads(p.read_text(encoding="utf-8")) for p in (MON / "grafana" / "dashboards").glob("*.json")}


def test_MON_003_override_adds_exactly_prometheus_grafana_cadvisor_node_exporter_and_pins_images():
    assert set(MSVC) == {"prometheus", "alertmanager", "tempo", "grafana", "cadvisor", "node-exporter"}
    assert not set(MSVC) & set(MAIN_COMPOSE["services"])  # an override that adds, never replaces
    for name, svc in MSVC.items():
        tag = svc["image"].rsplit(":", 1)[1]
        assert tag != "latest" and re.match(r"v?\d+\.\d+", tag), name


def test_MON_003_nothing_new_is_public_by_default_grafana_and_prometheus_are_loopback_exporters_internal():
    assert MSVC["grafana"]["ports"] == ["${GRAFANA_BIND:-127.0.0.1}:${GRAFANA_PORT:-3001}:3000"]
    assert MSVC["prometheus"]["ports"] == ["127.0.0.1:${PROMETHEUS_PORT:-9091}:9090"]
    assert (
        "ports" not in MSVC["cadvisor"]
        and "ports" not in MSVC["node-exporter"]
        and "ports" not in MSVC["tempo"]
        and "ports" not in MSVC["alertmanager"]
    )
    assert MSVC["tempo"]["expose"] == ["3200", "4317", "4318"]
    assert MSVC["alertmanager"]["expose"] == ["9093"]
    assert "ports" in MAIN_COMPOSE["services"]["orchestrator"]
    assert MAIN_COMPOSE["services"]["orchestrator"]["ports"] == ["8000:8000"]  # 9100 is never published


def test_MON_003_grafana_needs_an_admin_password_from_env_and_has_no_anonymous_access():
    g = MSVC["grafana"]["environment"]
    assert g["GF_SECURITY_ADMIN_PASSWORD"].startswith("${GRAFANA_ADMIN_PASSWORD:?")
    assert g["GF_AUTH_ANONYMOUS_ENABLED"] == "false" and g["GF_USERS_ALLOW_SIGN_UP"] == "false"
    assert "GRAFANA_ADMIN_PASSWORD" in (ROOT / ".env.vm.example").read_text(encoding="utf-8")
    assert not re.search(r"GRAFANA_ADMIN_PASSWORD=\S", (ROOT / ".env.vm.example").read_text(encoding="utf-8"))


def test_MON_003_every_prometheus_target_is_a_compose_service_and_files_are_mounted():
    prom = yaml.safe_load((MON / "prometheus" / "prometheus.yml").read_text(encoding="utf-8"))
    services = set(MSVC) | set(MAIN_COMPOSE["services"])
    for job in prom["scrape_configs"]:
        for t in job["static_configs"][0]["targets"]:
            host = t.split(":")[0]
            assert host in services or host == "localhost", (job["job_name"], t)
    assert "orchestrator:9100" in prom["scrape_configs"][0]["static_configs"][0]["targets"]
    assert prom["rule_files"] == ["/etc/prometheus/alerts.yml"] and (MON / "prometheus" / "alerts.yml").is_file()
    assert prom["alerting"]["alertmanagers"][0]["static_configs"][0]["targets"] == ["alertmanager:9093"]
    vols = " ".join(
        MSVC["grafana"]["volumes"]
        + MSVC["prometheus"]["volumes"]
        + MSVC["tempo"]["volumes"]
        + MSVC["alertmanager"]["volumes"]
    )
    for mount in (
        "infra/monitoring/prometheus",
        "infra/monitoring/alertmanager",
        "infra/monitoring/tempo/tempo.yml",
        "infra/monitoring/grafana/provisioning",
        "infra/monitoring/grafana/dashboards",
    ):
        assert mount in vols
    assert {"prometheus_data", "alertmanager_data", "grafana_data", "tempo_data"} <= set(MON_COMPOSE["volumes"])


def test_MON_003_grafana_provisioning_points_at_the_prometheus_container_and_the_dashboard_folder():
    ds = yaml.safe_load((MON / "grafana/provisioning/datasources/prometheus.yml").read_text(encoding="utf-8"))
    (source,) = ds["datasources"]
    assert source["url"] == "http://prometheus:9090" and source["uid"] == "prometheus"
    prov = yaml.safe_load((MON / "grafana/provisioning/dashboards/dashboards.yml").read_text(encoding="utf-8"))
    assert prov["providers"][0]["options"]["path"] == "/var/lib/grafana/dashboards"
    home = MSVC["grafana"]["environment"]["GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH"]
    assert home == "/var/lib/grafana/dashboards/codeguardian-overview.json"


def test_MON_003_dashboards_are_valid_cover_the_workbook_tiles_and_use_the_provisioned_datasource():
    boards = dashboards()
    assert set(boards) == {
        "codeguardian-overview.json",
        "codeguardian-infra.json",
        "codeguardian-traceability.json",
    }
    uids = [b["uid"] for b in boards.values()]
    assert len(set(uids)) == 3
    for name, b in boards.items():
        ids = [p["id"] for p in b["panels"]]
        assert len(ids) == len(set(ids)), name
        for p in b["panels"]:
            if p["type"] == "row":
                continue
            if name == "codeguardian-traceability.json":
                assert p["datasource"]["uid"] in {"tempo", "elasticsearch", "prometheus"} and p["targets"]
            else:
                assert p["datasource"]["uid"] == "prometheus" and p["targets"] and all(t["expr"] for t in p["targets"])
        for link in b["links"]:
            assert link["url"].rsplit("/", 1)[1] in uids
    titles = " ".join(p["title"] for p in boards["codeguardian-overview.json"]["panels"]).lower()
    for tile in ("scans over time", "scan duration", "block rate", "validator rejection rate", "tokens per scan"):
        assert tile in titles, tile  # the five tiles of infra/workbook.json (OBS-003)


def test_MON_003_every_codeguardian_metric_used_by_a_dashboard_or_alert_is_really_exported():
    exported = set(re.findall(r"^# TYPE (\S+) ", generate_latest(Metrics().registry).decode(), re.M))
    exported |= {n.removesuffix("_total") for n in exported}
    text = "".join(json.dumps(b) for b in dashboards().values()) + (MON / "prometheus/alerts.yml").read_text(
        encoding="utf-8"
    )
    used = {re.sub(r"_(bucket|sum|count)$", "", n) for n in re.findall(r"codeguardian_[a-z_]+", text)}
    assert used, "no codeguardian_* series referenced"
    unknown = {n for n in used if n not in exported and n.removesuffix("_total") not in exported}
    assert not unknown, f"dashboards/alerts query series that the app never exports: {sorted(unknown)}"


def test_MON_003_alert_rules_parse_and_have_severity_and_summary():
    rules = yaml.safe_load((MON / "prometheus/alerts.yml").read_text(encoding="utf-8"))["groups"][0]["rules"]
    assert {r["alert"] for r in rules} >= {"OrchestratorDown", "ScanFailed", "ScanSlow", "ContainerRestarted"}
    for r in rules:
        assert r["expr"] and r["labels"]["severity"] in {"critical", "warning"} and r["annotations"]["summary"]
