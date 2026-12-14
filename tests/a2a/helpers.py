"""Raw A2A protocol client used by tests to look at the Task itself (the production client returns only the output)."""

from __future__ import annotations

import asyncio
import uuid

import httpx
from a2a.client.card_resolver import A2ACardResolver
from a2a.client.client import ClientConfig
from a2a.client.client_factory import create_client
from a2a.helpers.proto_helpers import new_data_part
from a2a.types import a2a_pb2 as pb

KEY = "int-key-123456"


async def _raw(base: str, skill: str, inp: dict, context_id: str, key: str | None = KEY):
    headers = {"X-Internal-Key": key} if key else {}
    async with httpx.AsyncClient(headers=headers, timeout=20) as http:
        card = await A2ACardResolver(http, base).get_agent_card()
        card.supported_interfaces[0].url = base
        client = await create_client(card, ClientConfig(streaming=False, httpx_client=http))
        msg = pb.Message(message_id=str(uuid.uuid4()), context_id=context_id, role=pb.ROLE_USER,
                         parts=[new_data_part({"skill": skill, "input": inp})])  # fmt: skip
        task = None
        async for ev in client.send_message(pb.SendMessageRequest(message=msg)):
            if ev.HasField("task"):
                task = ev.task
        return task


def raw_task(base: str, skill: str, inp: dict, context_id: str, key: str | None = KEY):
    return asyncio.run(_raw(base, skill, inp, context_id, key))
