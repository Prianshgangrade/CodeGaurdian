"""LLM access for agents (context/01 D17). AzureLLM = LangChain AzureChatOpenAI structured output; FakeLLM = tests."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any, Protocol, TypeVar

from pydantic import BaseModel

from common.config import Settings
from common.logging import scan_id_var
from common.telemetry import get_tracer, span_error

T = TypeVar("T", bound=BaseModel)
Usage = dict[str, int]  # {"prompt_tokens": n, "completion_tokens": n}


class LLMError(Exception):
    pass


class LLM(Protocol):
    def structured(self, system: str, user: str, schema: type[T]) -> tuple[T, Usage]: ...


def add_usage(a: Usage, b: Usage) -> Usage:
    return {k: a.get(k, 0) + b.get(k, 0) for k in ("prompt_tokens", "completion_tokens")}


class AzureLLM:
    """Keyless Azure OpenAI chat (Entra token). Retries 429s; drops `temperature` for models that reject it."""

    def __init__(self, cfg: Settings, retries: int = 3):
        self.cfg, self.retries = cfg, retries
        self._temperature: float | None = 0
        self._model: Any = None

    def _chat(self):
        if self._model is None:
            from common.azure_clients import chat_model

            self._model = chat_model(self.cfg, temperature=self._temperature)
        return self._model

    def structured(self, system: str, user: str, schema: type[T]) -> tuple[T, Usage]:
        attrs: dict[str, str | int] = {"cg.deployment": self.cfg.chat_deployment, "cg.schema": schema.__name__}
        sid = scan_id_var.get()
        if sid:
            attrs["cg.scan_id"] = sid
        with get_tracer("codeguardian").start_as_current_span(f"llm.{schema.__name__}", attributes=attrs) as span:
            last: Exception | None = None
            for attempt in range(self.retries + 1):
                try:
                    runnable = self._chat().with_structured_output(schema, include_raw=True)
                    out = runnable.invoke([("system", system), ("human", user)])
                    if out.get("parsed") is None:
                        raise LLMError(f"model output did not match {schema.__name__}: {out.get('parsing_error')}")
                    meta = getattr(out.get("raw"), "usage_metadata", None) or {}
                    usage = {
                        "prompt_tokens": int(meta.get("input_tokens", 0)),
                        "completion_tokens": int(meta.get("output_tokens", 0)),
                    }
                    span.set_attribute("cg.prompt_tokens", usage["prompt_tokens"])
                    span.set_attribute("cg.completion_tokens", usage["completion_tokens"])
                    return out["parsed"], usage
                except LLMError as e:
                    span_error(span, e)
                    raise
                except Exception as e:  # noqa: BLE001 - classify by message/type below
                    last = e
                    msg = str(e).lower()
                    if "temperature" in msg:
                        # reasoning models take the default temperature only. Several threads may hit this at once, so
                        # retry (bounded by `retries`) even if another thread already dropped it.
                        self._temperature, self._model = None, None
                        continue
                    if type(e).__name__ == "RateLimitError" or "429" in msg:
                        time.sleep(min(2**attempt, 10))
                        continue
                    span_error(span, e)
                    raise LLMError(f"{type(e).__name__}: {e}") from e
            err = LLMError(f"LLM call failed after retries: {last}")
            span_error(span, err)
            raise err


class FakeLLM:
    """responses: list of objects/exceptions returned in order, or callable(system, user, schema) -> object."""

    def __init__(self, responses: list[Any] | Callable[[str, str, type], Any] | None = None):
        self.responses = responses if responses is not None else []
        self.calls: list[dict] = []

    def structured(self, system: str, user: str, schema: type[T]) -> tuple[T, Usage]:
        self.calls.append({"system": system, "user": user, "schema": schema})
        r = self.responses(system, user, schema) if callable(self.responses) else self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        if isinstance(r, dict):
            r = schema.model_validate(r)
        return r, {"prompt_tokens": max(1, len(system + user) // 4), "completion_tokens": 10}


def get_llm(cfg: Settings) -> LLM:
    return AzureLLM(cfg)
