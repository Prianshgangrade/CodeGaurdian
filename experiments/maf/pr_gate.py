"""PR Gate as a Microsoft Agent Framework agent (MAF track, context/04 section 1).

Same split as the LangGraph path: the decision is `common.gate.decide` (deterministic, no LLM); the agent only wires it
to the github-mcp tools (update_check_run, submit_review, post_comment), which are exposed as MAF `FunctionTool`s.
"""

from __future__ import annotations

import json
from typing import Any

from agent_framework import AgentResponse, BaseAgent, FunctionTool, Message, tool

from common.gate import decide
from common.mcp_client import ToolClient

CHECK_NAME = "CodeGuardian AI"


def github_tools(client: ToolClient) -> dict[str, FunctionTool]:
    """github-mcp tool names (context/02 section 3.3) as MAF function tools over any ToolClient (HTTP or fake)."""

    @tool(name="update_check_run", description="Complete the CodeGuardian AI check run.", approval_mode="never_require")
    def update_check_run(
        repo: str, check_run_id: int, conclusion: str, title: str, summary: str, annotations: list[dict]
    ) -> dict:
        return client.call(
            "update_check_run",
            repo=repo,
            check_run_id=check_run_id,
            conclusion=conclusion,
            title=title,
            summary=summary,
            annotations=annotations,
        )

    @tool(name="submit_review", description="Submit the PR review.", approval_mode="never_require")
    def submit_review(repo: str, pr_number: int, commit_sha: str, event: str, body: str) -> dict:
        return client.call(
            "submit_review", repo=repo, pr_number=pr_number, commit_sha=commit_sha, event=event, body=body
        )

    @tool(name="post_comment", description="Post the summary comment.", approval_mode="never_require")
    def post_comment(repo: str, pr_number: int, body: str) -> dict:
        return client.call("post_comment", repo=repo, pr_number=pr_number, body=body)

    return {t.name: t for t in (update_check_run, submit_review, post_comment)}


def _annotations(decision: dict, findings: list[dict]) -> list[dict]:
    blocking, warning = set(decision["blocking_finding_ids"]), set(decision["warning_finding_ids"])
    out = []
    for f in findings:
        if f["id"] in blocking or f["id"] in warning:
            level = "failure" if f["id"] in blocking and not decision["overridden"] else "warning"
            out.append(
                {
                    "path": f["file_path"],
                    "start_line": f["start_line"],
                    "end_line": f["end_line"],
                    "annotation_level": level,
                    "title": f"{f['id']} {f['severity']}: {f['title']}"[:255],
                    "message": str(f.get("explanation", ""))[:600],
                }
            )
    return out


class PRGateAgent(BaseAgent):
    """Input: one user message whose text is JSON `{validated_findings, failure, override, repo, pr_number, head_sha,
    check_run_id}`. Output: `AgentResponse.value` = the gate decision plus `check_conclusion` / `review_event`."""

    def __init__(self, client: ToolClient, **kw: Any):
        super().__init__(name="pr-gate-maf", description="Deterministic PR security gate (MAF)", **kw)
        self.tools = github_tools(client)

    async def run(
        self, messages=None, *, stream=False, session=None, function_invocation_kwargs=None, client_kwargs=None
    ):  # noqa: ANN001
        if stream:
            raise NotImplementedError("streaming is not supported by the deterministic gate")
        msgs = [messages] if isinstance(messages, (str, Message)) else list(messages or [])
        text = msgs[-1] if msgs and isinstance(msgs[-1], str) else (msgs[-1].text if msgs else "{}")
        inp = json.loads(text)
        d = decide(inp.get("validated_findings") or [], failure=inp.get("failure"), override=inp.get("override"))
        decision = d.model_dump()
        blocked = d.decision == "BLOCK"
        conclusion, event = ("failure", "REQUEST_CHANGES") if blocked else ("success", "APPROVE")
        summary = f"CodeGuardian AI decision: {d.decision}\n" + "\n".join(f"- {r}" for r in d.reasons[:20])
        if inp.get("check_run_id") is not None:
            kw = {"repo": inp["repo"], "pr_number": inp["pr_number"]}
            await self.tools["update_check_run"].invoke(
                arguments={
                    "repo": inp["repo"],
                    "check_run_id": inp["check_run_id"],
                    "conclusion": conclusion,
                    "title": f"{CHECK_NAME}: {d.decision}",
                    "summary": summary,
                    "annotations": _annotations(decision, inp.get("validated_findings") or []),
                },
                skip_parsing=True,
            )
            await self.tools["submit_review"].invoke(
                arguments={**kw, "commit_sha": inp["head_sha"], "event": event, "body": summary}, skip_parsing=True
            )
            await self.tools["post_comment"].invoke(arguments={**kw, "body": summary}, skip_parsing=True)
        value = {**decision, "check_conclusion": conclusion, "review_event": event}
        return AgentResponse(messages=[Message("assistant", [json.dumps(value)])], value=value)
