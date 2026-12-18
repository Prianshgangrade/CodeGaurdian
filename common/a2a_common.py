"""A2A server/client plumbing shared by the five agents (a2a-sdk 1.4.1, protobuf API). context/02 section 5.

Wire format: JSON-RPC at POST /, one user message with one data part {"skill","input"}, context_id = scan_id.
Success: Task COMPLETED with one artifact whose single data part is the output.
Failure: Task FAILED whose status message has one data part {"code","message"}.
"""

from __future__ import annotations

import asyncio
import hmac
import uuid
from collections.abc import Callable
from typing import Any

from a2a.helpers.proto_helpers import get_data_parts, new_data_part, new_task_from_user_message
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import add_a2a_routes_to_fastapi, create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore, TaskUpdater
from a2a.types import a2a_pb2 as pb
from google.protobuf import json_format
from starlette.requests import Request

from common.http import create_app, error_response
from common.logging import bind, get_logger
from common.telemetry import get_tracer, span_error


class SkillError(Exception):
    """An agent-side failure with a contract error code (context/02 section 1)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


def _error_of(e: Exception) -> tuple[str, str]:
    if isinstance(e, SkillError):
        return e.code, e.message
    code = getattr(e, "code", None)
    if isinstance(code, str) and code.isupper():  # McpToolError and friends
        return "UPSTREAM_FAILED", f"{code}: {getattr(e, 'detail', e)}"
    if isinstance(e, ValueError):
        return "VALIDATION_ERROR", str(e)
    return "INTERNAL", f"{type(e).__name__}: {e}"


def plain(value: Any) -> Any:
    """protobuf Value stores numbers as doubles: turn integral floats back into ints (line numbers, counts)."""
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [plain(v) for v in value]
    return value


class SkillExecutor(AgentExecutor):
    def __init__(self, service: str, skills: set[str], run: Callable[[str, dict], dict]):
        self.service, self.skills, self.run = service, skills, run
        self.log = get_logger(service)

    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        msg = context.message
        task_id, context_id = context.task_id, context.context_id  # context_id is the scan_id
        if context.current_task is None:
            await event_queue.enqueue_event(new_task_from_user_message(msg))
        up = TaskUpdater(event_queue, task_id, context_id)
        with bind(scan_id=context_id):
            try:
                datas = get_data_parts(msg.parts)
                if len(datas) != 1 or not isinstance(datas[0], dict) or "skill" not in datas[0]:
                    raise SkillError("VALIDATION_ERROR", 'message needs one data part {"skill","input"}')
                skill, inp = datas[0]["skill"], plain(datas[0].get("input") or {})
                if skill not in self.skills:
                    raise SkillError("VALIDATION_ERROR", f"unknown skill {skill!r}")
                with get_tracer("codeguardian").start_as_current_span(
                    f"a2a.skill.{skill}",
                    attributes={"cg.service": self.service, "cg.skill": skill, "cg.scan_id": context_id or ""},
                ) as span:
                    self.log.info("task started", extra={"skill": skill})
                    try:
                        out = await asyncio.to_thread(self.run, skill, inp)
                    except Exception as e:
                        span_error(span, e)
                        raise
                    await up.add_artifact([new_data_part(out)], name="output")
                    await up.complete()
                    self.log.info("task completed", extra={"skill": skill})
            except Exception as e:  # noqa: BLE001 - every failure becomes a failed Task, never a crashed server
                code, message = _error_of(e)
                self.log.warning("task failed", extra={"code": code, "error": message})
                await up.failed(up.new_agent_message([new_data_part({"code": code, "message": message})]))

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        await TaskUpdater(event_queue, context.task_id, context.context_id).cancel()


def build_card(
    name: str, description: str, skills: list[tuple[str, str, str]], url: str, version: str = "1.0.0"
) -> pb.AgentCard:
    return pb.AgentCard(
        name=name,
        description=description,
        version=version,
        supported_interfaces=[pb.AgentInterface(url=url, protocol_binding="JSONRPC", protocol_version="1.0")],
        capabilities=pb.AgentCapabilities(streaming=False),
        default_input_modes=["application/json"],
        default_output_modes=["application/json"],
        skills=[pb.AgentSkill(id=i, name=n, description=d, tags=["codeguardian"]) for i, n, d in skills],
    )


def contract_card(card: pb.AgentCard, url: str) -> dict:
    """context/02 section 5 card: {name, description, version, url, skills:[{id,name,description}], authentication}."""
    d = json_format.MessageToDict(card)
    d["url"] = url
    d["skills"] = [{"id": s.id, "name": s.name, "description": s.description} for s in card.skills]
    d["authentication"] = {"schemes": ["internal-key"]}
    return d


def create_agent_app(
    service: str,
    name: str,
    description: str,
    skills: list[tuple[str, str, str]],
    run: Callable[[str, dict], dict],
    internal_key: Callable[[], str | None],
    url: str,
):
    """FastAPI app: /health, /.well-known/agent.json (contract card), /.well-known/agent-card.json (SDK card), POST / (JSON-RPC)."""
    app = create_app(service)
    card = build_card(name, description, skills, url)
    handler = DefaultRequestHandler(
        agent_executor=SkillExecutor(service, {s[0] for s in skills}, run),
        task_store=InMemoryTaskStore(),
        agent_card=card,
    )
    add_a2a_routes_to_fastapi(
        app,
        agent_card_routes=create_agent_card_routes(card),
        jsonrpc_routes=create_jsonrpc_routes(handler, rpc_url="/"),
    )

    @app.get("/.well-known/agent.json")
    async def agent_json():
        return contract_card(card, url)

    @app.middleware("http")
    async def internal_key_mw(request: Request, call_next):
        if request.url.path == "/health" or request.url.path.startswith("/.well-known/"):
            return await call_next(request)
        got, want = request.headers.get("X-Internal-Key"), internal_key()
        if not (got and want and hmac.compare_digest(got.encode(), want.encode())):
            r = error_response(401, "UNAUTHENTICATED", "missing or invalid X-Internal-Key")
            r.headers["X-Request-Id"] = request.headers.get("X-Request-Id") or str(uuid.uuid4())
            return r
        return await call_next(request)

    return app
