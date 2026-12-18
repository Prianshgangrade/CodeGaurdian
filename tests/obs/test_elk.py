"""D21 log analytics stack (Elasticsearch + Logstash + Kibana + Filebeat): static wiring checks, no Docker engine needed.
Proposed feature ids ELK-001..004 (see harness/progress.md). What these cannot show: that the images start on a Docker host."""

import io
import json
import logging
import re
from pathlib import Path

import yaml

from common.logging import JsonFormatter, bind

ROOT = Path(__file__).resolve().parents[2]
ELK = ROOT / "infra" / "elk"
COMPOSE = yaml.safe_load((ROOT / "docker-compose.elk.yml").read_text(encoding="utf-8"))
SVC = COMPOSE["services"]
MAIN = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
MONITORING = yaml.safe_load((ROOT / "docker-compose.monitoring.yml").read_text(encoding="utf-8"))
PIPELINE = (ELK / "logstash" / "pipeline" / "logstash.conf").read_text(encoding="utf-8")
TEMPLATE = json.loads((ELK / "elasticsearch" / "index-template.json").read_text(encoding="utf-8"))
OBJECTS = [
    json.loads(line) for line in (ELK / "kibana" / "codeguardian.ndjson").read_text(encoding="utf-8").splitlines()
]


def logger_to(buf: io.StringIO) -> logging.Logger:
    """A private logger using the real JsonFormatter (not get_logger, whose handler is shared process-wide)."""
    log = logging.getLogger(f"elk-test-{id(buf)}")
    log.handlers.clear()
    log.propagate = False
    handler = logging.StreamHandler(buf)
    handler.setFormatter(JsonFormatter("orchestrator"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    return log


def sample_log_line() -> dict:
    """One line exactly as a CodeGuardian service prints it (the real formatter, so the contract cannot drift)."""
    buf = io.StringIO()
    log = logger_to(buf)
    with bind(scan_id="11111111-2222-4333-8444-555555555555", request_id="req-1"):
        log.error("validator failed", extra={"error_type": "LLMError", "attempt": 2})
    return json.loads(buf.getvalue().splitlines()[-1])


# ------------------------------------------------------------------------------------------ ELK-001 compose
def test_ELK_001_override_adds_exactly_the_elastic_stack_and_pins_one_version():
    assert set(SVC) == {"elasticsearch", "es-setup", "logstash", "kibana", "kibana-setup", "filebeat"}
    assert not set(SVC) & (set(MAIN["services"]) | set(MONITORING["services"]))  # adds, never replaces
    versions = {SVC[n]["image"].rsplit(":", 1)[1] for n in ("elasticsearch", "logstash", "kibana", "filebeat")}
    assert versions == {"8.19.26"}  # the four products of one stack release
    for n in ("es-setup", "kibana-setup"):
        assert re.fullmatch(r"\d+\.\d+\.\d+", SVC[n]["image"].rsplit(":", 1)[1]), n
        assert SVC[n]["restart"] == "no"  # one-shot jobs


def test_ELK_001_only_kibana_publishes_a_port_and_only_on_the_loopback_by_default():
    published = {n: s["ports"] for n, s in SVC.items() if "ports" in s}
    assert published == {"kibana": ["${KIBANA_BIND:-127.0.0.1}:5601:5601"]}
    assert SVC["elasticsearch"]["expose"] == ["9200"] and SVC["logstash"]["expose"] == ["5044"]


def test_ELK_001_elasticsearch_security_is_on_and_every_password_comes_from_env():
    es = SVC["elasticsearch"]["environment"]
    assert es["xpack.security.enabled"] == "true" and es["discovery.type"] == "single-node"
    assert es["ELASTIC_PASSWORD"].startswith("${ELASTIC_PASSWORD:?")
    assert SVC["kibana"]["environment"]["ELASTICSEARCH_USERNAME"] == "kibana_system"  # never the superuser
    for name, key in (("logstash", "ELK_SERVICE_PASSWORD"), ("kibana", "ELASTICSEARCH_PASSWORD")):
        assert "${ELK_SERVICE_PASSWORD:?" in SVC[name]["environment"][key]
    text = (ROOT / "docker-compose.elk.yml").read_text(encoding="utf-8")
    assert not re.search(r"(?i)password\"?:\s*\"?[A-Za-z0-9]{6,}\"?\s*$", text, re.M)  # no literal password anywhere


def test_ELK_001_start_order_jobs_before_kibana_and_logstash_and_heaps_are_capped():
    assert SVC["es-setup"]["depends_on"]["elasticsearch"]["condition"] == "service_healthy"
    for n in ("kibana", "logstash"):
        assert SVC[n]["depends_on"]["es-setup"]["condition"] == "service_completed_successfully"
    assert SVC["kibana-setup"]["depends_on"]["kibana"]["condition"] == "service_healthy"
    assert "logstash" in SVC["filebeat"]["depends_on"]
    assert "-Xmx512m" in SVC["elasticsearch"]["environment"]["ES_JAVA_OPTS"]
    assert "-Xmx256m" in SVC["logstash"]["environment"]["LS_JAVA_OPTS"]
    assert {"elasticsearch_data", "filebeat_data"} <= set(COMPOSE["volumes"])


def test_ELK_001_filebeat_mounts_docker_logs_and_socket_read_only_and_is_the_only_root_service():
    fb = SVC["filebeat"]
    assert "/var/lib/docker/containers:/var/lib/docker/containers:ro" in fb["volumes"]
    assert "/var/run/docker.sock:/var/run/docker.sock:ro" in fb["volumes"]
    assert any(v.startswith("./infra/elk/filebeat/filebeat.yml:") and v.endswith(":ro") for v in fb["volumes"])
    assert fb["user"] == "root" and "--strict.perms=false" in fb["command"]
    assert [n for n, s in SVC.items() if s.get("user") == "root"] == ["filebeat"]


def test_ELK_001_env_templates_and_context_know_the_new_keys():
    for f in (".env.example", ".env.vm.example"):
        text = (ROOT / f).read_text(encoding="utf-8")
        for key in ("ELASTIC_PASSWORD", "ELK_SERVICE_PASSWORD"):
            assert re.search(rf"^{key}=$", text, re.M), (f, key)  # blank: the human generates them
    ctx = (ROOT / "context" / "01-architecture.md").read_text(encoding="utf-8")
    assert "| D21 |" in ctx and "`ELASTIC_PASSWORD`" in ctx


# ------------------------------------------------------------------------------------------ ELK-002 shipping and parsing
def test_ELK_002_filebeat_reads_container_logs_ships_to_logstash_and_skips_the_logging_stack_itself():
    cfg = yaml.safe_load((ELK / "filebeat" / "filebeat.yml").read_text(encoding="utf-8"))
    (inp,) = cfg["filebeat.inputs"]
    assert inp["type"] == "container" and inp["paths"] == ["/var/lib/docker/containers/*/*.log"]
    assert cfg["output.logstash"]["hosts"] == ["logstash:5044"]
    drop = next(p["drop_event"] for p in cfg["processors"] if "drop_event" in p)
    skipped = {next(iter(c["equals"].values())) for c in drop["when"]["or"]}
    assert skipped == {"filebeat", "logstash", "elasticsearch", "kibana", "es-setup", "kibana-setup"}
    assert skipped <= set(SVC)  # every skipped name is a real service of the ELK file
    assert "beats {" in PIPELINE and "port => 5044" in PIPELINE


def test_ELK_002_the_pipeline_uses_exactly_the_fields_our_services_print():
    line = sample_log_line()
    assert {"ts", "level", "service", "message", "request_id", "scan_id", "error_type"} <= set(line)
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", line["ts"])  # what date { ISO8601 } parses
    assert line["scan_id"] == "11111111-2222-4333-8444-555555555555" and line["level"] == "ERROR"
    for field in ("ts", "level", "service", "scan_id", "request_id", "message", "error_type", "exc"):
        assert f'"[app][{field}]"' in PIPELINE, field
    assert 'match => ["[app][ts]", "ISO8601"]' in PIPELINE and 'target => "@timestamp"' in PIPELINE


def test_ELK_002_pipeline_output_matches_the_template_index_and_the_write_only_user():
    assert 'index => "codeguardian-logs-%{+YYYY.MM.dd}"' in PIPELINE
    assert 'user => "codeguardian_writer"' in PIPELINE and 'password => "${ELK_SERVICE_PASSWORD}"' in PIPELINE
    assert "manage_template => false" in PIPELINE and "ilm_enabled => false" in PIPELINE
    assert TEMPLATE["index_patterns"] == ["codeguardian-logs-*"]
    role = json.loads((ELK / "elasticsearch" / "role-writer.json").read_text(encoding="utf-8"))
    assert role["indices"][0]["names"] == ["codeguardian-logs-*"]
    assert set(role["indices"][0]["privileges"]) <= {"create_index", "create", "index", "write"}  # write only
    assert role["cluster"] == ["monitor"]  # Logstash's startup health check (GET /) needs it; read-only


def test_ELK_002_every_cg_field_the_pipeline_writes_is_mapped_and_unknown_fields_cannot_reject_a_line():
    mapping = TEMPLATE["template"]["mappings"]
    assert mapping["dynamic"] is False and mapping["properties"]["cg"]["dynamic"] is False
    written = set(re.findall(r'"\[cg\]\[(\w+)\]"', PIPELINE)) | set(re.findall(r"\[cg\]\[(\w+)\]", PIPELINE))
    assert written, "pipeline writes no cg fields"
    assert written <= set(mapping["properties"]["cg"]["properties"]), written - set(
        mapping["properties"]["cg"]["properties"]
    )
    assert TEMPLATE["template"]["settings"]["index.lifecycle.name"] == "codeguardian-logs"
    assert TEMPLATE["template"]["settings"]["number_of_replicas"] == 0  # single node: green, not yellow


def test_ELK_002_logstash_masks_token_shaped_strings_like_common_logging_does():
    patterns = re.findall(r'"message", "(.+?)", "(.+?)"', PIPELINE)
    assert len(patterns) >= 4
    samples = {
        "token ghp_" + "a" * 30 + " in url": "ghp_",
        "key sk-" + "b" * 24: "sk-bbbb",
        "aws AKIA" + "C" * 16: "AKIACCCC",
        "Authorization: Bearer abcdef0123456789": "abcdef0123",
    }
    for text, leaked in samples.items():
        out = text
        for pat, repl in patterns:
            pat_py = pat[4:] if pat.startswith("(?i)") else pat
            out = re.sub(pat_py, repl, out, flags=re.I if pat.startswith("(?i)") else 0)
        assert leaked not in out and "***" in out, (text, out)


def test_ELK_002_a_masked_secret_in_our_json_line_stays_masked_through_the_formatter():
    buf = io.StringIO()
    log = logger_to(buf)
    log.error("call failed token=ghp_" + "z" * 30)
    assert "ghp_" + "z" * 30 not in buf.getvalue()  # masked at the source; Logstash only adds a second layer
    assert JsonFormatter("x")  # formatter class is the one Logstash's field names come from


# ------------------------------------------------------------------------------------------ ELK-003 setup jobs
def test_ELK_003_setup_scripts_and_files_exist_and_match_the_compose_mounts():
    es_script = (ELK / "setup" / "es-setup.sh").read_text(encoding="utf-8")
    kb_script = (ELK / "setup" / "kibana-setup.sh").read_text(encoding="utf-8")
    assert "\r" not in es_script and "\r" not in kb_script  # LF: they run inside Linux containers
    assert (ROOT / ".gitattributes").read_text(encoding="utf-8").count("eol=lf") >= 2
    for rel in ("ilm-policy.json", "index-template.json", "role-writer.json", "role-reader.json"):
        json.loads((ELK / "elasticsearch" / rel).read_text(encoding="utf-8").replace("__RETENTION_DAYS__", "14"))
        assert rel in es_script
    for needle in (
        "/_ilm/policy/codeguardian-logs",
        "/_index_template/codeguardian-logs",
        "codeguardian_writer",
        "codeguardian_reader",
        "kibana_system",
    ):
        assert needle in es_script, needle
    assert "set -eu" in es_script and "set -eu" in kb_script
    assert SVC["es-setup"]["entrypoint"] == ["sh", "/setup/es-setup.sh"]
    assert SVC["kibana-setup"]["entrypoint"] == ["sh", "/setup/kibana-setup.sh"]
    assert any(v.endswith("/setup/elasticsearch:ro") for v in SVC["es-setup"]["volumes"])
    assert any(v.endswith("/setup/kibana:ro") for v in SVC["kibana-setup"]["volumes"])
    assert "codeguardian.ndjson" in kb_script and "overwrite=true" in kb_script


def test_ELK_003_retention_placeholder_is_filled_from_the_env_default():
    policy = (ELK / "elasticsearch" / "ilm-policy.json").read_text(encoding="utf-8")
    assert policy.count("__RETENTION_DAYS__") == 1
    assert SVC["es-setup"]["environment"]["RETENTION_DAYS"] == "${ELK_RETENTION_DAYS:-14}"


# ------------------------------------------------------------------------------------------ ELK-004 Kibana content
def test_ELK_004_saved_objects_are_valid_unique_and_every_reference_resolves():
    keys = [(o["type"], o["id"]) for o in OBJECTS]
    assert len(keys) == len(set(keys))
    have = set(keys)
    for o in OBJECTS:
        for ref in o["references"]:
            assert (ref["type"], ref["id"]) in have, (o["id"], ref)
    kinds = {t for t, _ in keys}
    assert kinds == {"index-pattern", "search", "visualization", "dashboard"}
    (dv,) = [o for o in OBJECTS if o["type"] == "index-pattern"]
    assert dv["attributes"]["title"] == "codeguardian-logs-*" and dv["attributes"]["timeFieldName"] == "@timestamp"


def test_ELK_004_dashboard_panels_point_at_real_objects_and_it_is_the_home_page():
    boards = {o["id"]: o for o in OBJECTS if o["type"] == "dashboard"}
    assert {"codeguardian-logs", "codeguardian-traceability"} <= set(boards)
    for dash_id, dash in boards.items():
        panels = json.loads(dash["attributes"]["panelsJSON"])
        refs = {r["name"]: r for r in dash["references"]}
        assert len(panels) >= 6, dash_id
        for p in panels:
            ref = refs[p["panelRefName"]]
            assert ref["type"] == p["type"] and p["gridData"]["x"] + p["gridData"]["w"] <= 48
    assert "/app/dashboards#/view/codeguardian-logs" in (ELK / "setup" / "kibana-setup.sh").read_text(encoding="utf-8")


def test_ELK_004_every_field_a_saved_object_uses_is_mapped_in_the_template():
    mapped = {f"cg.{k}" for k in TEMPLATE["template"]["mappings"]["properties"]["cg"]["properties"]}
    mapped |= {"@timestamp", "message", "compose_service", "stream", "container.name"}
    text = ""
    for o in OBJECTS:
        a = o["attributes"]
        text += (
            json.dumps(a.get("columns", []))
            + a.get("visState", "")
            + a.get("kibanaSavedObjectMeta", {}).get("searchSourceJSON", "")
        )
    used = set(re.findall(r"\b(cg\.[a-z_]+)\b", text))
    assert used and used <= mapped, used - mapped
    for o in OBJECTS:
        if o["type"] == "visualization":
            assert json.loads(o["attributes"]["visState"])["aggs"], o["id"]


def test_ELK_004_visualizations_use_the_attribute_names_kibana_8_accepts():
    """Kibana 8 rejects unknown attributes on import ('[attributes.uiState]: definition for this key is missing')."""
    allowed = {"title", "description", "visState", "uiStateJSON", "version", "kibanaSavedObjectMeta"}
    for o in OBJECTS:
        if o["type"] == "visualization":
            assert set(o["attributes"]) == allowed, (o["id"], set(o["attributes"]) ^ allowed)
            assert json.loads(o["attributes"]["uiStateJSON"]) == {}
