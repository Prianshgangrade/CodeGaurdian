"""AGENT_MODE=a2a: call the five agents over A2A (a2a-sdk client, JSON-RPC). context/02 section 5.

One user message, one data part {"skill","input"}, context_id = scan_id. Timeouts and connection errors are retried
(A2A_RETRIES) and then become AgentError('unreachable'); a FAILED task becomes AgentError('failed') and is never retried.
"""

from __future__ import annotations

import asyncio
import uuid

import httpx
from a2a.client.card_resolver import A2ACardResolver
from a2a.client.client import ClientConfig
from a2a.client.client_factory import create_client
from a2a.client.errors import A2AClientError, A2AClientTimeoutError, AgentCardResolutionError
from a2a.helpers.proto_helpers import get_data_parts, new_data_part
from a2a.types import a2a_pb2 as pb
from opentelemetry.trace import SpanKind

from common.a2a_common import plain
from common.asyncutil import run_sync
from common.config import Settings
from common.logging import get_logger, request_id_var
from common.telemetry import get_tracer, inject_trace_headers, span_error
from services.orchestrator.clients.agents import AGENTS, AgentError

log = get_logger("orchestrator")


def agent_urls(cfg: Settings) -> dict[str, str]:
    return {
        "scanner": cfg.scanner_a2a_url,
        "validator": cfg.validator_a2a_url,
        "report": cfg.report_a2a_url,
        "report-validator": cfg.report_validator_a2a_url,
        "pr-gate": cfg.prgate_a2a_url,
    }


class _Unreachable(Exception):
    pass


class A2AAgents:
    def __init__(self, cfg: Settings, urls: dict[str, str] | None = None):
        self.cfg = cfg
        self.urls = urls or agent_urls(cfg)

    def call(self, agent: str, skill: str, input: dict) -> dict:
        if agent not in AGENTS or skill not in AGENTS[agent]:
            raise AgentError("failed", agent, f"unknown skill {skill!r}")
        attempts = 1 + max(0, self.cfg.a2a_retries)
        last = ""
        for n in range(1, attempts + 1):
            try:
                return run_sync(self._once(agent, skill, input))
            except _Unreachable as e:
                last = str(e)
                log.warning("agent unreachable", extra={"agent": agent, "attempt": n, "error": last})
        raise AgentError("unreachable", agent, f"{last} (after {attempts} attempts)")

    async def _once(self, agent: str, skill: str, input: dict) -> dict:
        timeout = float(self.cfg.a2a_timeout_seconds)
        base = self.urls[agent].rstrip("/")
        scan_id = input.get("scan_id") or str(uuid.uuid4())
        with get_tracer("codeguardian").start_as_current_span(
            f"a2a.{agent}.{skill}",
            kind=SpanKind.CLIENT,
            attributes={"cg.agent": agent, "cg.skill": skill, "cg.scan_id": scan_id, "cg.mode": "a2a"},
        ) as span:
            headers = {
                "X-Internal-Key": self.cfg.internal_api_key or "",
                "X-Request-Id": request_id_var.get() or str(uuid.uuid4()),
            }
            inject_trace_headers(headers)
            try:
                async with httpx.AsyncClient(headers=headers, timeout=timeout) as http:
                    return await asyncio.wait_for(self._send(http, base, agent, skill, input, scan_id), timeout)
            except (TimeoutError, httpx.TransportError, A2AClientTimeoutError) as e:
                span_error(span, e)
                raise _Unreachable(f"{type(e).__name__}: {e}") from e
            except A2AClientError as e:
                span_error(span, e)
                if (
                    "Network communication error" in str(e)
                    or isinstance(e, AgentCardResolutionError)
                    and e.status_code is None
                ):
                    raise _Unreachable(str(e)) from e
                raise AgentError("failed", agent, f"UPSTREAM_FAILED: {e}") from e
            except Exception as e:
                span_error(span, e)
                raise

    async def _send(
        self, http: httpx.AsyncClient, base: str, agent: str, skill: str, input: dict, scan_id: str
    ) -> dict:
        card = await A2ACardResolver(http, base).get_agent_card()  # discovery
        card.supported_interfaces[0].url = base  # the configured address is the one we know is reachable
        client = await create_client(card, ClientConfig(streaming=False, httpx_client=http))
        msg = pb.Message(
            message_id=str(uuid.uuid4()),
            context_id=scan_id,
            role=pb.ROLE_USER,
            parts=[new_data_part({"skill": skill, "input": input})],
        )
        task = None
        async for ev in client.send_message(pb.SendMessageRequest(message=msg)):
            if ev.HasField("task"):
                task = ev.task
        if task is None:
            raise AgentError("failed", agent, "UPSTREAM_FAILED: no task in response")
        if task.status.state == pb.TASK_STATE_COMPLETED:
            outs = [d for a in task.artifacts for d in get_data_parts(a.parts)]
            if len(outs) != 1 or not isinstance(outs[0], dict):
                raise AgentError("failed", agent, "UPSTREAM_FAILED: completed task without a single data artifact")
            return plain(outs[0])
        err = (get_data_parts(task.status.message.parts) or [{}])[0] if task.status.HasField("message") else {}
        code, message = err.get("code", "INTERNAL"), err.get("message", pb.TaskState.Name(task.status.state))
        raise AgentError("failed", agent, f"UPSTREAM_FAILED: {code}: {message}")
