"""Orchestrator service: starts runs (full / PR), keeps the run record, resumes paused runs, applies overrides."""

from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.trace import Link, Status, StatusCode

from common.config import Settings
from common.http import ApiError
from common.logging import bind, get_logger
from common.mcp_client import ToolClient
from common.memory import FeedbackMemory
from common.metrics import METRICS, Metrics
from common.stores import DocStore
from common.telemetry import ScanTelemetry, get_tracer, span_error
from common.timeutil import now_iso
from services.orchestrator.graph import GraphDeps, build_graph, counts_of, total_usage
from services.orchestrator.runs import RunRecorder
from services.orchestrator.uploads import repo_name

log = get_logger("orchestrator")


class SyncExecutor:
    """Runs jobs inline (tests). Production uses a ThreadPoolExecutor."""

    def submit(self, fn, *args):
        fn(*args)


class OrchestratorService:
    def __init__(
        self,
        cfg: Settings,
        graph_deps: GraphDeps,
        store: DocStore,
        checkpointer: Any,
        executor: Any = None,
        metrics: Metrics | None = None,
    ):
        self.cfg, self.tools, self.store = cfg, graph_deps.tools, store
        self.clock = graph_deps.clock
        graph_deps.on_status = self._on_status
        self.checkpointer = checkpointer
        self.graph = build_graph(graph_deps, checkpointer)
        self.runs = RunRecorder(store)
        self.telemetry = ScanTelemetry()
        self.metrics = metrics or METRICS
        self.feedback = FeedbackMemory(store)
        self.executor = executor or ThreadPoolExecutor(max_workers=4, thread_name_prefix="scan")
        self._trigger_links: dict[str, trace.SpanContext] = {}

    def _record_trigger_span(self, scan_id: str) -> None:
        span = trace.get_current_span()
        ctx = span.get_span_context()
        if ctx.is_valid:
            span.set_attribute("cg.scan_id", scan_id)
            self._trigger_links[scan_id] = ctx

    # ------------------------------------------------------------------ run record
    def _bind(self, scan_id: str, repo: str) -> None:
        if hasattr(self.checkpointer, "bind"):  # CosmosCheckpointSaver: partition key of this thread's checkpoints
            self.checkpointer.bind(scan_id, repo)

    def _on_status(self, scan_id: str, status: str) -> None:
        try:
            self.runs.update(scan_id, status=status)
        except KeyError:
            pass

    @staticmethod
    def _config(scan_id: str) -> dict:
        return {"configurable": {"thread_id": scan_id}}

    def _finalize(self, scan_id: str, started: float) -> None:
        """Copy the graph's end state into the run record: completed | failed | awaiting_review."""
        snap = self.graph.get_state(self._config(scan_id))
        v = snap.values
        decision = v.get("decision") or {}
        fields: dict[str, Any] = {
            "commit": v.get("commit"),
            "counts": counts_of(v.get("validated_findings", [])),
            "report_links": v.get("report_links"),
            "errors": v.get("errors", []),
            "decision": decision.get("decision") if v.get("mode") == "pr" else None,
            "overridden": bool(decision.get("overridden")),
            "duration_ms": int((self.clock() - started) * 1000),
        }
        if snap.next:
            fields["status"] = "awaiting_review"
        else:
            fields["status"] = "failed" if v.get("failure") or not v.get("report_links") else "completed"
            if v.get("failure") and not fields["errors"]:
                fields["errors"] = [f"{v['failure']['reason']}: {v['failure'].get('detail', '')}"]
        self.runs.update(scan_id, **fields)
        usage = total_usage(v)
        span = trace.get_current_span()
        if span.is_recording():
            span.set_attribute("cg.status", fields["status"])
            span.set_attribute("cg.duration_ms", fields["duration_ms"])
            span.set_attribute("cg.tokens", int(usage.get("prompt_tokens", 0)) + int(usage.get("completion_tokens", 0)))
            span.set_attribute("cg.tool_calls", int(usage.get("tool_calls", 0)))
            span.set_attribute("cg.findings_total", sum(fields["counts"].values()))
            if fields["decision"]:
                span.set_attribute("cg.gate_decision", fields["decision"])
            if fields["status"] == "failed":
                span.set_status(Status(StatusCode.ERROR, (fields["errors"] or ["scan failed"])[0][:300]))
        try:
            rej = len(v.get("rejected", []))
            self.telemetry.record_scan(
                scan_id,
                v.get("mode", "full"),
                fields["status"],
                fields["duration_ms"],
                usage,
                fields["counts"],
                fields["decision"],
                candidates=len(v.get("validated_findings", [])) + rej,
                rejected=rej,
            )
        except Exception:  # noqa: BLE001 - telemetry must never break a run
            log.warning("telemetry failed")
        try:
            rej = len(v.get("rejected", []))
            self.metrics.record_scan(
                v.get("mode", "full"),
                fields["status"],
                fields["duration_ms"],
                usage,
                fields["counts"],
                fields["decision"],
                candidates=len(v.get("validated_findings", [])) + rej,
                rejected=rej,
            )
        except Exception:  # noqa: BLE001 - metrics must never break a run either
            log.warning("prometheus metrics failed")

    def _run(self, scan_id: str, state: dict | None) -> None:
        started = self.clock()
        self.metrics.active.inc()
        link_ctx = self._trigger_links.pop(scan_id, None)
        links = [Link(link_ctx)] if link_ctx and link_ctx.is_valid else None
        run_attrs: dict[str, str] = {"cg.scan_id": scan_id}
        if state:
            if state.get("mode"):
                run_attrs["cg.mode"] = str(state["mode"])
            if state.get("repo"):
                run_attrs["cg.repository"] = str(state["repo"])
        try:
            with (
                get_tracer("codeguardian").start_as_current_span(
                    "scan.run", context=Context(), links=links, attributes=run_attrs
                ) as span,
                bind(scan_id=scan_id),
            ):
                try:
                    self.graph.invoke(state, self._config(scan_id))
                    self._finalize(scan_id, started)
                except Exception as e:  # noqa: BLE001 - last resort: never leave a run `running`
                    span.set_attribute("cg.status", "failed")
                    span_error(span, e)
                    log.exception("run crashed", extra={"error_type": type(e).__name__})
                    try:
                        self.runs.update(scan_id, status="failed", errors=[f"crash: {type(e).__name__}: {e}"])
                    except KeyError:
                        pass
                    try:
                        self.metrics.record_crash(
                            (state or {}).get("mode") or (self.runs.find(scan_id) or {}).get("mode", "full")
                        )
                    except Exception:  # noqa: BLE001
                        log.warning("prometheus metrics failed")
        finally:
            self.metrics.active.dec()

    # ------------------------------------------------------------------ entry points
    def start_scan(self, repo_url: str, ref: str = "main", name: str | None = None) -> str:
        if repo_url.startswith("upload://"):  # an uploaded zip (D19): memory is kept per upload name
            repo = f"upload/{repo_name(name) if name else repo_url[-8:]}"
        else:
            repo = "/".join(repo_url.rstrip("/").removesuffix(".git").split("/")[-2:])
        scan_id = str(uuid.uuid4())
        self.runs.create(scan_id, repo, "full", ref)
        self._bind(scan_id, repo)
        self._record_trigger_span(scan_id)
        state = {
            "scan_id": scan_id,
            "repo": repo,
            "repo_url": repo_url,
            "ref": ref,
            "mode": "full",
            "retry_count": 0,
            "started_at": self.clock(),
            "deadline": self.clock() + self.cfg.scan_timeout_seconds,
        }
        self.executor.submit(self._run, scan_id, state)
        return scan_id

    def start_pr(self, repo: str, pr_number: int, head_sha: str, head_clone_url: str, ref: str) -> str:
        scan_id = str(uuid.uuid4())
        self._record_trigger_span(scan_id)
        try:
            check = self.tools.call(
                "create_check_run", repo=repo, head_sha=head_sha, name="CodeGuardian AI", status="in_progress"
            )
        except Exception as e:  # noqa: BLE001 - without a check the PR cannot be gated: refuse the event (GitHub shows it failed)
            raise ApiError(502, "UPSTREAM_FAILED", f"could not create check run: {e}") from e
        self.runs.create(scan_id, repo, "pr", ref, pr_number=pr_number, check_run_id=check["check_run_id"])
        self._bind(scan_id, repo)
        state = {
            "scan_id": scan_id,
            "repo": repo,
            "ref": ref,
            "mode": "pr",
            "retry_count": 0,
            "started_at": self.clock(),
            "deadline": self.clock() + self.cfg.pr_timeout_seconds,
            "pr": {
                "number": pr_number,
                "head_sha": head_sha,
                "head_clone_url": head_clone_url,
                "check_run_id": check["check_run_id"],
            },
        }
        self.executor.submit(self._run, scan_id, state)
        return scan_id

    def override(self, scan_id: str, user: str, reason: str) -> dict:
        run = self.runs.find(scan_id)
        if run is None:
            raise ApiError(404, "NOT_FOUND", "unknown scan_id")
        if run["status"] != "awaiting_review":
            raise ApiError(409, "CONFLICT", f"run is {run['status']}, not awaiting_review")
        ov = {"user": user, "reason": reason, "timestamp": now_iso()}
        self.runs.update(scan_id, override=ov, status="running")
        self.graph.update_state(self._config(scan_id), {"override": ov})
        self._record_trigger_span(scan_id)
        self.executor.submit(self._run, scan_id, None)
        return self.view(scan_id)

    def view(self, scan_id: str) -> dict | None:
        r = self.runs.find(scan_id)
        if r is None:
            return None
        return {
            "scan_id": r["id"],
            "mode": r["mode"],
            "repository": r["repository"],
            "ref": r["ref"],
            "commit": r["commit"],
            "status": r["status"],
            "decision": r["decision"],
            "overridden": r["overridden"],
            "counts": r["counts"],
            "report_links": r["report_links"],
            "errors": r["errors"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    def recover_interrupted(self) -> int:
        """At start-up: a run still queued/running belongs to a process that no longer exists. Mark it failed (never leave it spinning)."""
        n = 0
        for r in self.runs.list(None, 1000):
            if r["status"] in ("queued", "running"):
                msg = "interrupted: the service restarted while this run was in progress"
                self.runs.update(r["id"], status="failed", errors=[*r.get("errors", []), msg])
                n += 1
        return n

    def list_runs(self, mode: str | None = None, limit: int = 50) -> list[dict]:
        """Run summaries for the UI (newest first). Same fields as view(), plus pr_number and duration_ms."""
        out = []
        for r in self.runs.list(mode, limit):
            v = self.view(r["id"]) or {}
            out.append({**v, "pr_number": r.get("pr_number"), "duration_ms": r.get("duration_ms")})
        return out

    def report_file(self, scan_id: str, fmt: str) -> Path | str | None:
        """Local report file path, or the http(s) link for a blob-backed report; None when not published yet."""
        r = self.runs.find(scan_id)
        links = (r or {}).get("report_links") or {}
        link = links.get(fmt)
        if not link:
            return None
        if link.startswith(("http://", "https://")):
            return link
        return Path(self.cfg.work_dir).resolve() / "reports" / scan_id / f"report.{fmt}"

    # ------------------------------------------------------------------ webhook dedupe
    def claim_delivery(self, delivery_id: str, repository: str) -> bool:
        """True if this delivery id is new (and is now recorded); False for a duplicate."""
        key = f"delivery:{delivery_id}"
        if self.store.get("runs", repository, key):
            return False
        self.store.upsert(
            "runs", repository, {"id": key, "type": "delivery", "scan_id": None, "received_at": now_iso()}
        )
        return True

    def release_delivery(self, delivery_id: str, repository: str) -> None:
        self.store.delete("runs", repository, f"delivery:{delivery_id}")

    def tag_delivery(self, delivery_id: str, repository: str, scan_id: str) -> None:
        key = f"delivery:{delivery_id}"
        doc = self.store.get("runs", repository, key)
        if doc:
            self.store.upsert("runs", repository, {**doc, "scan_id": scan_id})


def make_checkpointer(cfg: Settings, store: DocStore):
    """STORE_BACKEND=cosmos -> checkpoints in the Cosmos `runs` container; local -> SQLite file."""
    if cfg.store_backend == "cosmos":
        from common.cosmos_checkpointer import CosmosCheckpointSaver

        return CosmosCheckpointSaver(store)
    import sqlite3

    from langgraph.checkpoint.sqlite import SqliteSaver

    Path(cfg.work_dir).mkdir(parents=True, exist_ok=True)
    return SqliteSaver(sqlite3.connect(str(Path(cfg.work_dir) / "checkpoints.db"), check_same_thread=False))


def build_service(cfg: Settings, tools: ToolClient | None = None, agents: Any = None) -> OrchestratorService:
    """Wire real dependencies (local or cloud per the backend switches)."""
    from common.mcp_client import HttpToolClient
    from common.stores import get_store
    from common.toolmap import tool_urls

    if tools is None:
        tools = HttpToolClient(tool_urls(cfg, ("repo", "github")), cfg.internal_api_key)
    if agents is None:
        from services.orchestrator.clients.factory import make_agents

        agents = make_agents(cfg)
    store = get_store(cfg)
    return OrchestratorService(
        cfg, GraphDeps(cfg=cfg, agents=agents, tools=tools), store, make_checkpointer(cfg, store)
    )
