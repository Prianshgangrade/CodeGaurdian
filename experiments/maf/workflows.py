"""MAF workflows (context/04 section 9 flow, re-expressed with Microsoft Agent Framework executors).

* `sequential_workflow`: Scanner -> Validator -> PR Gate (a chain of executors).
* `concurrent_workflow`: security scan and quality scan fan out in parallel, a merger fans in (dedupe on fingerprint).
Scan/validate steps are injected callables so tests (and the LangGraph agents) can plug in fakes or real agents.
"""

from __future__ import annotations

import inspect
import json
from collections.abc import Callable
from typing import Any

from agent_framework import Executor, Workflow, WorkflowBuilder, WorkflowContext, handler

from experiments.maf.pr_gate import PRGateAgent

Findings = list[dict]


class ScannerExecutor(Executor):
    def __init__(self, scan: Callable[[dict], Findings], id: str = "scanner"):
        super().__init__(id=id)
        self._scan = scan

    @handler
    async def run(self, job: dict, ctx: WorkflowContext[dict]) -> None:
        await ctx.send_message({**job, "candidate_findings": self._scan(job)})


class ValidatorExecutor(Executor):
    def __init__(self, validate: Callable[[dict], Findings]):
        super().__init__(id="validator")
        self._validate = validate

    @handler
    async def run(self, job: dict, ctx: WorkflowContext[dict]) -> None:
        await ctx.send_message({**job, "validated_findings": self._validate(job)})


class PRGateExecutor(Executor):
    def __init__(self, agent: PRGateAgent):
        super().__init__(id="pr_gate")
        self._agent = agent

    @handler
    async def run(self, job: dict, ctx: WorkflowContext[dict, dict]) -> None:
        resp = await self._agent.run(json.dumps(job))
        await ctx.yield_output(resp.value)


def sequential_workflow(
    scan: Callable[[dict], Findings], validate: Callable[[dict], Findings], gate: PRGateAgent
) -> Workflow:
    scanner, validator, pr_gate = ScannerExecutor(scan), ValidatorExecutor(validate), PRGateExecutor(gate)
    return WorkflowBuilder(start_executor=scanner).add_chain([scanner, validator, pr_gate]).build()


class _Dispatch(Executor):
    def __init__(self):
        super().__init__(id="dispatch")

    @handler
    async def run(self, job: dict, ctx: WorkflowContext[dict]) -> None:
        await ctx.send_message(job)  # fan-out edges deliver the same job to both scanners


class _Merge(Executor):
    def __init__(self):
        super().__init__(id="merge")

    @handler
    async def run(self, results: list[dict], ctx: WorkflowContext[Any, dict]) -> None:
        merged: dict[str, dict] = {}
        for part in results:
            for f in part["candidate_findings"]:
                merged.setdefault(f["fingerprint"], f)
        await ctx.yield_output(
            {"candidate_findings": list(merged.values()), "branches": sorted(p["branch"] for p in results)}
        )


class _Branch(Executor):
    def __init__(self, scan: Callable[[dict], Findings], id: str):
        super().__init__(id=id)
        self._scan = scan

    @handler
    async def run(self, job: dict, ctx: WorkflowContext[dict]) -> None:
        found = self._scan(job)
        if inspect.isawaitable(found):  # async scanners run truly concurrently (asyncio) inside one superstep
            found = await found
        await ctx.send_message({"branch": self.id, "candidate_findings": found})


def concurrent_workflow(
    security_scan: Callable[[dict], Findings], quality_scan: Callable[[dict], Findings]
) -> Workflow:
    dispatch, sec, qual, merge = (
        _Dispatch(),
        _Branch(security_scan, "security"),
        _Branch(quality_scan, "quality"),
        _Merge(),
    )
    return (
        WorkflowBuilder(start_executor=dispatch)
        .add_fan_out_edges(dispatch, [sec, qual])
        .add_fan_in_edges([sec, qual], merge)
        .build()
    )
