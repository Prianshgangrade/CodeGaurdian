# LangGraph vs Microsoft Agent Framework (MAF) for CodeGuardian

One-page comparison from the same system built twice: the production path (LangGraph, `services/orchestrator/graph.py`) and the
MAF experiment (`experiments/maf/`, agent-framework 1.27.0, orchestrations 1.4.2). The gate decision is `common.gate.decide` in both,
so MAF-001 proves identical decisions on the five policy fixtures (`experiments/maf/tests/test_maf.py`).

| Aspect | LangGraph (production) | MAF (experiment) |
|---|---|---|
| **Lines of code** (`python -m experiments.maf.loc`, no blanks/comments/docstrings) | 417 for the full pipeline (prepare, fan-out scan, validate, report retry loop, budget, fail-closed, human review) + 103 for the PR gate agent | 83 for the gate agent + 78 for a sequential and a concurrent workflow. **Not feature-equivalent**: MAF only covers the gate and the two workflow shapes, not retries, budgets or the PR/full split. |
| **State handling** | One typed `ScanState` dict with per-key reducers (`add_unique` dedupes findings by fingerprint, `first_failure`); parallel `Send` branches merge into it automatically. | No global state object: executors pass typed messages along edges; shared data goes through `ctx.set_state/get_state`. Merging is explicit (a fan-in executor, our `_Merge`). Less ceremony, but we write the reducer logic by hand. |
| **Human-in-the-loop** | `interrupt_before=["human_review"]`, then `update_state(override)` and `invoke(None)` resume the paused thread. Worked as-is in ORC-008/WHK-008. | `ctx.request_info(...)` plus a `response_handler` and `workflow.run(responses=...)`: first-class, event-based; not exercised in this experiment. |
| **Checkpointing** | Checkpointer per thread (`SqliteSaver` locally; Cosmos saver planned, MEM-007). The graph resumes after a restart. | `checkpoint_storage` (`InMemory`/`FileCheckpointStorage`) on the builder or `run(checkpoint_id=...)`; checkpoints per superstep. Cosmos storage exists as a separate package (`agent-framework-azure-cosmos`), not evaluated. |
| **Observability** | We wrap nodes ourselves (`bind(scan_id)`, `common/telemetry.py` spans/metrics). LangSmith-style tracing is not used. | Built-in OpenTelemetry (`agent_framework.observability`) for agents, tools and workflow executors; closer to Azure Monitor out of the box. |
| **Deployment** | Plain FastAPI + uvicorn container (in-process or A2A per agent); nothing Azure-specific. | Hosting packages for Foundry (`agent-framework-foundry-hosting`), A2A (`agent-framework-a2a`) and Azure Functions exist; the Foundry hosting package needs `mcp>=2.2`, which conflicts with our `mcp<2` pin, so we did not install it. |

## Takeaways
- **Fit:** the CodeGuardian flow is a fixed graph with retries, a time budget and a deterministic gate; LangGraph's explicit state, reducers and interrupt/resume matched it directly. MAF expresses the same shape with less glue for simple chains and fan-out/fan-in.
- **Cost of MAF today:** a very large dependency tree (over 30 `agent-framework-*` packages pulled in by the meta package; installing it upgraded `mcp` to 2.x and we had to re-pin `mcp<2`). Install only `agent-framework-core` plus the pieces needed.
- **Verified here:** executors, `WorkflowBuilder` chains, fan-out/fan-in running two scans concurrently, `FunctionTool` wrappers over github-mcp tool names, a `BaseAgent` subclass. **Not verified:** LLM-backed MAF agents, MAF checkpoint/resume and human-in-the-loop, Foundry hosting.
- **Recommendation:** keep LangGraph as the orchestrator; MAF is a reasonable second implementation for the gate and for simple pipelines once the `mcp` version conflict is resolved.
