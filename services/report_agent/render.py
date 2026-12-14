"""HTML (nine sections of context/04 section 6) and PDF (from the HTML) renderers. Everything is html-escaped."""

from __future__ import annotations

import io
from html import escape as e

SEVS = ("critical", "major", "minor", "info")
CATS = ("vulnerability", "bug", "code_smell", "error")
CSS = (
    "body{font-family:Helvetica,Arial,sans-serif;font-size:10pt;color:#13202b}h1{font-size:20pt}h2{font-size:14pt;margin-top:18pt}"
    "table{border-collapse:collapse;width:100%}th,td{border:1px solid #b7c3ce;padding:3pt;text-align:left;vertical-align:top}"
    "th{background:#e9eef2}pre{background:#f3f5f7;border:1px solid #d5dde4;padding:4pt;font-size:8pt}"
    ".sev-critical{color:#b00020;font-weight:bold}.sev-major{color:#c25400;font-weight:bold}.sev-minor{color:#8a6d00}.sev-info{color:#566676}"
    ".finding{border:1px solid #b7c3ce;padding:6pt;margin-bottom:8pt}.muted{color:#566676}"
)


def _table(headers: list[str], rows: list[list]) -> str:
    head = "".join(f"<th>{e(str(h))}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{e(str(c))}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def _kv(rows: list[tuple[str, object]]) -> str:
    return (
        "<table>" + "".join(f"<tr><th width='25%'>{e(k)}</th><td>{e(str(v))}</td></tr>" for k, v in rows) + "</table>"
    )


def _finding(f: dict) -> str:
    refs = ", ".join(x for x in (f.get("cwe"), f.get("owasp")) if x) or "-"
    cites = ", ".join(f.get("citations") or []) or "-"
    return (
        f"<div class='finding'><h3>{e(f['id'])}: {e(f['title'])}</h3>"
        f"<p><span class='sev-{e(f['severity'])}'>{e(f['severity'].upper())}</span> | {e(f['category'])} | "
        f"confidence {f.get('confidence', 0):.2f} | status {e(str(f.get('status') or '-'))}</p>"
        f"<p><b>Location:</b> {e(f['file_path'])}, lines {f['start_line']} to {f['end_line']}</p>"
        f"<p><b>Evidence</b></p><pre>{e(f['evidence'])}</pre>"
        f"<p><b>Explanation:</b> {e(f['explanation'])}</p><p><b>Reference:</b> {e(refs)}"
        f"{' | rule ' + e(f['rule_id']) if f.get('rule_id') else ''}</p>"
        f"<p><b>Suggested fix:</b> {e(f['suggested_fix'])}</p><p class='muted'>Sources: {e(cites)}</p></div>"
    )


def render_html(r: dict) -> str:
    s, sc, c = r["summary"], r["scope"], r["summary"]["counts"]
    gate = s.get("gate")
    tools = ", ".join(f"{t.get('name', '')} {t.get('version', '')}".strip() for t in s.get("tools", [])) or "-"
    models = ", ".join(f"{k}: {v}" for k, v in (s.get("models") or {}).items()) or "-"
    out = [
        f"<html><head><meta charset='utf-8'><title>CodeGuardian report {e(r['report_id'])}</title><style>{CSS}</style></head><body>"
    ]
    out.append(f"<h1>CodeGuardian AI report</h1><p class='muted'>{e(s['repository'])} @ {e(s['ref'])}</p>")
    out.append(
        "<h2>1. Executive summary</h2>"
        + _kv(
            [
                ("Repository", s["repository"]),
                ("Branch", s["ref"]),
                ("Commit", s.get("commit") or "-"),
                ("Scan date", s["scan_date"]),
                ("Mode", s["mode"]),
                ("Tools", tools),
                ("Models", models),
                ("Overall risk", s["risk_rating"]),
                ("By severity", ", ".join(f"{k} {v}" for k, v in c["by_severity"].items())),
                ("By category", ", ".join(f"{k} {v}" for k, v in c["by_category"].items())),
                ("Gate result", (gate or {}).get("decision", "n/a (full scan)")),
            ]
        )
    )
    skipped = sc.get("files_skipped") or []
    out.append(
        "<h2>2. Scope and method</h2>"
        + _kv(
            [
                ("Files scanned", len(sc.get("files_scanned", []))),
                ("Files skipped", len(skipped)),
                ("Tools", tools),
                ("Knowledge sources", ", ".join(sc.get("knowledge_sources") or []) or "-"),
                ("Limits", ", ".join(f"{k}={v}" for k, v in (sc.get("limits") or {}).items()) or "-"),
                ("Partial scan", "yes" if sc.get("partial") else "no"),
            ]
        )
    )
    if skipped:
        out.append(_table(["Skipped file", "Reason"], [[x.get("path", ""), x.get("reason", "")] for x in skipped[:50]]))
    by_pair = {(f["severity"], f["category"]): 0 for f in r["findings"]}
    for f in r["findings"]:
        by_pair[(f["severity"], f["category"])] += 1
    out.append(
        "<h2>3. Findings overview</h2>"
        + _table(["Severity"] + list(CATS), [[sv] + [by_pair.get((sv, ct), 0) for ct in CATS] for sv in SEVS])
    )
    out.append(
        "<p><b>Top risky files</b></p>"
        + _table(["File", "Score"], [[x["file"], x["score"]] for x in r["overview"]["top_risky_files"]])
    )
    sc_counts = s["status_counts"]
    out.append(
        f"<p>New: {sc_counts['new']} | Existing: {sc_counts['existing']} | Fixed since last scan: {sc_counts['fixed']}</p>"
    )
    out.append("<h2>4. Detailed findings</h2>" + ("".join(_finding(f) for f in r["findings"]) or "<p>No findings.</p>"))
    sup = r["suppressed"]
    out.append(
        "<h2>5. Suppressed findings</h2>"
        + (
            _table(
                ["Finding", "Location", "Decision", "By", "When"],
                [
                    [
                        x["finding"].get("title", ""),
                        f"{x['finding'].get('file_path', '')}:{x['finding'].get('start_line', '')}",
                        x.get("decision", ""),
                        x.get("decided_by", ""),
                        x.get("decided_at", ""),
                    ]
                    for x in sup
                ],
            )
            if sup
            else "<p>None.</p>"
        )
    )
    ds = r["dependency_scan"]
    out.append(
        "<h2>6. Dependency and secret scan</h2><p><b>Vulnerable packages</b></p>"
        + (
            _table(
                ["Package", "Installed", "Fixed versions", "Advisory", "Finding"],
                [
                    [p["package"], p["installed"], ", ".join(p["fixed_versions"]), p["advisory"], p["finding_id"]]
                    for p in ds["vulnerable_packages"]
                ],
            )
            if ds["vulnerable_packages"]
            else "<p>None.</p>"
        )
        + "<p><b>Secrets (masked)</b></p>"
        + (
            _table(
                ["Finding", "File", "Line", "Masked"],
                [[x["finding_id"], x["file"], x["line"], x["masked"]] for x in ds["secrets"]],
            )
            if ds["secrets"]
            else "<p>None.</p>"
        )
    )
    q = r["code_quality"]
    out.append(
        f"<h2>7. Code quality</h2><p>Code smells: {q['metrics']['smell_count']} in {q['metrics']['files_with_smells']} file(s). "
        f"Findings: {e(', '.join(q['smell_finding_ids']) or '-')}</p>"
    )
    rec = r["recommendations"]
    out.append(
        "<h2>8. Recommendations</h2>"
        + _kv(
            [
                ("Fix first (critical)", ", ".join(rec["fix_first"]) or "-"),
                ("Fix next (major)", ", ".join(rec["fix_next"]) or "-"),
                ("Backlog", ", ".join(rec["backlog"]) or "-"),
            ]
        )
    )
    v = r.get("validation")
    out.append(
        "<h2>9. Validation record</h2>"
        + (
            _kv([("Status", v.get("status")), ("Validated at", v.get("validated_at", "-"))])
            + _table(
                ["Check", "Passed", "Detail"], [[x["name"], x["passed"], x["detail"]] for x in v.get("checks", [])]
            )
            if v
            else "<p>Not validated.</p>"
        )
    )
    out.append(
        "<h2>Appendix</h2><ul>"
        + "".join(f"<li>{e(x)}</li>" for x in r["appendix"]["limitations"])
        + "</ul></body></html>"
    )
    return "".join(out)


def render_pdf(html: str) -> bytes:
    from xhtml2pdf import pisa

    buf = io.BytesIO()
    res = pisa.CreatePDF(src=html, dest=buf)
    if res.err:
        raise RuntimeError(f"PDF rendering failed ({res.err} error(s))")
    return buf.getvalue()
