"""pr-gate-agent (context/02 section 5.5): deterministic policy (common/gate.py) + publishing the result through github-mcp. No LLM."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from common.config import Settings
from common.gate import Decision, decide
from common.logging import mask_known
from common.mcp_client import HttpToolClient, ToolClient
from common.toolmap import tool_urls

CHECK_NAME = "CodeGuardian AI"


@dataclass
class Deps:
    tools: ToolClient  # github-mcp tools: create_check_run, update_check_run, submit_review, post_comment


def build_deps(cfg: Settings) -> Deps:
    return Deps(tools=HttpToolClient(tool_urls(cfg, ("github",)), cfg.internal_api_key))


def _g(f: Any, name: str):
    return f.get(name) if isinstance(f, dict) else getattr(f, name)


def decide_pr(inp: dict) -> dict:
    d = decide(inp.get("validated_findings") or [], failure=inp.get("failure"), override=inp.get("override"))
    return d.model_dump()


def _summary(decision: Decision, findings: list[dict], links: dict | None, override: dict | None) -> str:
    c = decision.counts
    lines = [
        f"**CodeGuardian AI decision: {decision.decision}**",
        "",
        "| critical | major | minor | info |",
        "|---|---|---|---|",
        f"| {c['critical']} | {c['major']} | {c['minor']} | {c['info']} |",
        "",
    ]
    if decision.fail_closed:
        lines += [f"Scan did not complete safely, so the PR is blocked (fail closed). {decision.reasons[0]}", ""]
    elif decision.reasons:
        lines += [*(f"- {r}" for r in decision.reasons[:20]), ""]
    if decision.overridden and override:
        lines += [f"Approved by override: {override.get('user')} - {override.get('reason')}", ""]
    if links and links.get("html"):
        lines += [f"Full report: {links['html']}"]
    return "\n".join(lines)


def _annotations(decision: Decision, findings: list[dict]) -> list[dict]:
    blocking, warning = set(decision.blocking_finding_ids), set(decision.warning_finding_ids)
    out = []
    for f in findings:
        fid = _g(f, "id")
        if fid not in blocking and fid not in warning:
            continue
        level = "failure" if fid in blocking and not decision.overridden else "warning"
        sev = str(getattr(_g(f, "severity"), "value", _g(f, "severity")))
        out.append(
            {
                "path": _g(f, "file_path"),
                "start_line": _g(f, "start_line"),
                "end_line": _g(f, "end_line"),
                "annotation_level": level,
                "title": mask_known(f"{fid} {sev}: {_g(f, 'title')}", str(_g(f, "evidence")))[:255],
                "message": mask_known(str(_g(f, "explanation")), str(_g(f, "evidence")))[:600],
            }
        )
    return out


def publish_result(inp: dict, deps: Deps) -> dict:
    decision = Decision.model_validate(inp["decision"])
    findings = inp.get("findings") or []
    repo, pr, sha = inp["repo"], inp["pr_number"], inp["head_sha"]
    blocked = decision.decision == "BLOCK"
    conclusion = "failure" if blocked else "success"
    event = "REQUEST_CHANGES" if blocked else "APPROVE"
    check_id = inp.get("check_run_id")
    if not check_id:
        check_id = deps.tools.call("create_check_run", repo=repo, head_sha=sha, name=CHECK_NAME)["check_run_id"]
    override = None
    if decision.overridden and decision.reasons:
        user, _, reason = decision.reasons[0].removeprefix("override by ").partition(": ")
        override = {"user": user, "reason": reason}
    summary = _summary(decision, findings, inp.get("report_links"), override)
    title = {"BLOCK": "Blocked", "APPROVE_WITH_WARNINGS": "Approved with warnings", "APPROVE": "Approved"}[
        decision.decision
    ]
    if decision.overridden:
        title = "Approved (reviewer override)"
    upd = deps.tools.call(
        "update_check_run",
        repo=repo,
        check_run_id=check_id,
        conclusion=conclusion,
        title=f"{CHECK_NAME}: {title}",
        summary=summary,
        annotations=_annotations(decision, findings),
    )
    deps.tools.call("submit_review", repo=repo, pr_number=pr, commit_sha=sha, event=event, body=summary)
    comment = deps.tools.call("post_comment", repo=repo, pr_number=pr, body=summary)
    return {
        "check_conclusion": conclusion,
        "review_event": event,
        "comment_id": comment["comment_id"],
        "annotations_posted": upd.get("annotations_posted", 0),
    }


def run(skill: str, input: dict, deps: Deps | None = None) -> dict:
    if skill == "decide_pr":
        return decide_pr(input)
    if skill == "publish_result":
        if deps is None:
            raise ValueError("publish_result needs deps")
        return publish_result(input, deps)
    raise ValueError(f"unknown skill {skill!r}")
