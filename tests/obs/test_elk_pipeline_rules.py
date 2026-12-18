"""D21: the three Logstash rules that clean up the all-services view (level from logfmt, no health-check noise, cg.kind).
The regexes are read out of logstash.conf and applied in Python, so the rules are tested against real lines without a
Logstash install. Python and Logstash (Oniguruma) agree on these simple patterns; named groups are `(?<n>` there, `(?P<n>` here.
Proposed feature ids ELK-005..007 (see harness/progress.md)."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONF = (ROOT / "infra/elk/logstash/pipeline/logstash.conf").read_text(encoding="utf-8")
TEMPLATE = json.loads((ROOT / "infra/elk/elasticsearch/index-template.json").read_text(encoding="utf-8"))
OBJECTS = [
    json.loads(x) for x in (ROOT / "infra/elk/kibana/codeguardian.ndjson").read_text(encoding="utf-8").splitlines()
]


def py(pattern: str) -> str:
    return pattern.replace("(?<", "(?P<").replace("\\/", "/").replace('\\"', '"')


def level_patterns() -> list[str]:
    block = re.search(r'match => \{ "message" => \[(.+?)\] \}', CONF, re.S).group(1)
    return [py(m) for m in re.findall(r'"((?:[^"\\]|\\.)*)"', block)]


def level_of(line: str) -> str:
    """The cg.level a plain-text line ends up with: grok (first pattern that matches), uppercase, gsub, else UNKNOWN."""
    level = None
    for pat in level_patterns():
        m = re.search(pat, line)
        if m:
            level = m.group("lvl")
            break
    if level is None:
        return "UNKNOWN"
    level = level.upper()
    gsub = re.search(r'gsub => \["\[cg\]\[level\]", (.+?)\] \}', CONF).group(1)
    triples = re.findall(r'"\^(\w+)\$", "(\w+)"', gsub)
    for old, new in triples:
        level = re.sub(f"^{old}$", new, level)
    return level


def drop_regex() -> re.Pattern:
    raw = re.search(r"if \[message\] =~ /(.+?)/ \{\s*drop", CONF).group(1)
    return re.compile(py(raw))


# ------------------------------------------------------------------------------------------ ELK-005 level
def test_ELK_005_logfmt_levels_of_grafana_prometheus_and_node_exporter_are_read_and_normalised():
    cases = {
        'time=2026-12-17T07:15:33.805Z level=ERROR source=collector.go:168 msg="collector failed"': "ERROR",
        't=2026-12-17T07:15:30.513525213Z level=warn msg="manifest watcher" logger=search-manifest-watcher': "WARNING",
        "ts=2026-12-17T07:15:30Z caller=main.go level=info msg=ready": "INFO",
        'level=fatal msg="cannot start"': "CRITICAL",
        'level="debug" msg=x': "DEBUG",
        "level=trace msg=x": "DEBUG",
    }
    for line, want in cases.items():
        assert level_of(line) == want, line


def test_ELK_005_the_old_leading_level_word_still_wins_and_unknown_stays_unknown():
    assert level_of('INFO:     127.0.0.1:48526 - "GET /scans HTTP/1.1" 200 OK') == "INFO"
    assert level_of("WARNING: something odd") == "WARNING"
    assert level_of("Traceback (most recent call last):") == "UNKNOWN"
    assert level_of("the skill level=3 of the reviewer") == "UNKNOWN"  # `level=` followed by a non-level word


def test_ELK_005_errors_search_uses_the_normalised_names():
    (errors,) = [o for o in OBJECTS if o["id"] == "cg-search-errors"]
    assert "ERROR or CRITICAL or WARNING" in errors["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"]


# ------------------------------------------------------------------------------------------ ELK-006 health-check noise
def test_ELK_006_successful_health_checks_are_dropped_everything_else_is_kept():
    rx = drop_regex()
    assert rx.search('INFO:     127.0.0.1:55760 - "GET /health HTTP/1.1" 200 OK')
    assert rx.search('INFO:     127.0.0.1:41222 - "GET /health HTTP/1.0" 200 OK')
    for keep in (
        'INFO:     127.0.0.1:55760 - "GET /health HTTP/1.1" 503 Service Unavailable',  # a failing check is evidence
        'INFO:     127.0.0.1:55760 - "GET /health HTTP/1.1" 500 Internal Server Error',
        'INFO:     172.18.0.5:33000 - "POST /mcp HTTP/1.1" 200 OK',
        'INFO:     172.18.0.1:1 - "GET /scans HTTP/1.1" 200 OK',
        'INFO:     172.18.0.1:1 - "GET /healthz HTTP/1.1" 200 OK',
        '{"level": "INFO", "message": "GET /health handled"}',
    ):
        assert not rx.search(keep), keep
    assert re.search(r"if \[message\] =~ /.+?/ \{\s*drop \{ \}\s*\}", CONF)
    assert CONF.index("drop { }") < CONF.index("mutate {\n    gsub")  # dropped before any other work is done


# ------------------------------------------------------------------------------------------ ELK-007 cg.kind
def test_ELK_007_kind_rules_cover_five_kinds_in_a_sensible_order_and_are_mapped():
    kinds = re.findall(r'"\[cg\]\[kind\]" => "(\w+)"', CONF)
    assert kinds == [
        "tool_call",
        "scan",
        "access",
        "app",
        "infra",
    ]  # first match wins: a tool call is never just "scan"
    assert TEMPLATE["template"]["mappings"]["properties"]["cg"]["properties"]["kind"] == {"type": "keyword"}


def test_ELK_007_access_lines_are_recognised_and_logfmt_lines_are_not():
    raw = re.search(r"\[message\] =~ /(\^\[A-Z\]\+.+?)/ \{", CONF).group(1)
    rx = re.compile(py(raw))
    assert rx.search('INFO:     172.18.0.5:33000 - "POST /mcp HTTP/1.1" 200 OK')
    assert rx.search('INFO:     127.0.0.1:1 - "GET /scans/abc HTTP/1.1" 404 Not Found')
    assert not rx.search('time=2026-12-17T07:15:33Z level=ERROR msg="GET /x"')
    assert not rx.search("INFO:     Started server process [1]")


def test_ELK_007_our_own_services_are_app_not_infra_and_the_recent_search_shows_the_kind():
    assert '[compose_service] in ["orchestrator", "repo-mcp", "analysis-mcp", "github-mcp"]' in CONF
    (recent,) = [o for o in OBJECTS if o["id"] == "cg-search-recent"]
    assert "cg.kind" in recent["attributes"]["columns"]
    assert "cg.kind:scan" in recent["attributes"]["description"]


def test_ELK_008_http_status_extraction_and_kibana_latency_and_error_panels():
    m = re.search(r'match => \{ "message" => \x27(.+?)\x27 \}', CONF)
    assert m, "http_status grok rule missing"
    rx = re.compile(py(m.group(1)))
    hit = rx.search('INFO:     127.0.0.1:48526 - "GET /scans HTTP/1.1" 401 Unauthorized')
    assert hit and hit.group("http_code") == "401"
    assert TEMPLATE["template"]["mappings"]["properties"]["cg"]["properties"]["http_status"] == {"type": "long"}

    by_id = {o["id"]: o for o in OBJECTS}
    lat = json.loads(by_id["cg-vis-tools-latency"]["attributes"]["visState"])
    agg_types = {a["type"] for a in lat["aggs"]}
    assert {"count", "avg", "percentiles", "max", "terms"} <= agg_types
    pct = next(a for a in lat["aggs"] if a["type"] == "percentiles")
    assert pct["params"]["field"] == "cg.duration_ms" and pct["params"]["percents"] == [95]

    err = by_id["cg-search-http-errors"]
    assert "cg.http_status" in err["attributes"]["columns"]
    refs = {r["id"] for r in by_id["codeguardian-traceability"]["references"]}
    assert {"cg-vis-tools-latency", "cg-search-http-errors"} <= refs
