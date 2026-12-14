#!/usr/bin/env python3
"""Read-only Azure verification for the INF-* and DEP-* features (stdlib only; shells out to `az`).

    python harness/verify_azure.py <check> [<check> ...]

Checks: rg registry workspace environment openai chat-call search cosmos storage keyvault identity roles apps ingress
Resource names come from .env (AZ_* keys, see context/01 §4). The only non-read call is `chat-call`
(one tiny chat completion via `az rest`, Entra token - no keys). Exit 0 only if every requested check passes.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AZ = shutil.which("az")
APPS = [
    "orchestrator",
    "scanner-agent",
    "validator-agent",
    "report-agent",
    "report-validator-agent",
    "pr-gate-agent",
    "repo-mcp",
    "analysis-mcp",
    "github-mcp",
]
ROLES = [
    "Cognitive Services OpenAI User",
    "Search Index Data Contributor",
    "Storage Blob Data Contributor",
    "Key Vault Secrets User",
    "AcrPull",
]


def load_env() -> dict[str, str]:
    env = dict(os.environ)
    f = ROOT / ".env"
    if f.is_file():
        for line in f.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    return env


ENV = load_env()


def need(key: str) -> str:
    v = ENV.get(key, "")
    if not v:
        raise RuntimeError(f"{key} is not set (put it in .env; see .env.example)")
    return v


def az(*args: str, parse: bool = True):
    if not AZ:
        raise RuntimeError("Azure CLI (`az`) not found on PATH")
    cmd = [AZ, *args] + (["-o", "json"] if parse else [])
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
    if r.returncode != 0:
        raise RuntimeError(
            (r.stderr or r.stdout).strip().splitlines()[-1] if (r.stderr or r.stdout).strip() else "az failed"
        )
    return json.loads(r.stdout) if parse and r.stdout.strip() else r.stdout


def rg() -> str:
    g = az("group", "show", "-n", need("AZ_RESOURCE_GROUP"))
    want = ENV.get("AZ_LOCATION", "centralindia")
    assert g["location"] == want, f"location {g['location']} != {want}"
    return f"{g['name']} in {g['location']}"


def registry() -> str:
    return az("acr", "show", "-n", need("AZ_ACR_NAME"), "-g", need("AZ_RESOURCE_GROUP"))["loginServer"]


def workspace() -> str:
    return az(
        "monitor", "log-analytics", "workspace", "show", "-g", need("AZ_RESOURCE_GROUP"), "-n", need("AZ_LAW_NAME")
    )["name"]


def environment() -> str:
    return az("containerapp", "env", "show", "-g", need("AZ_RESOURCE_GROUP"), "-n", need("AZ_CAE_NAME"))["name"]


def openai() -> str:
    deps = az(
        "cognitiveservices",
        "account",
        "deployment",
        "list",
        "-g",
        need("AZ_RESOURCE_GROUP"),
        "-n",
        need("AZ_AOAI_NAME"),
    )
    state = {d["name"]: d["properties"]["provisioningState"] for d in deps}
    for n in (ENV.get("CHAT_DEPLOYMENT", "chat"), ENV.get("EMBED_DEPLOYMENT", "embed")):
        assert state.get(n) == "Succeeded", f"deployment {n!r} missing or not Succeeded (have {state})"
    return ", ".join(f"{k}={v}" for k, v in state.items())


def chat_call() -> str:
    acct = az("cognitiveservices", "account", "show", "-g", need("AZ_RESOURCE_GROUP"), "-n", need("AZ_AOAI_NAME"))
    ep = acct["properties"]["endpoint"].rstrip("/")
    dep = ENV.get("CHAT_DEPLOYMENT", "chat")
    ver = ENV.get("AOAI_API_VERSION", "2024-10-21")
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        json.dump(
            {
                "messages": [{"role": "user", "content": "Reply with the single word: pong"}],
                "max_completion_tokens": 32,
            },
            f,
        )
        body = f.name
    try:
        out = az(
            "rest",
            "--method",
            "post",
            "--resource",
            "https://cognitiveservices.azure.com",
            "--url",
            f"{ep}/openai/deployments/{dep}/chat/completions?api-version={ver}",
            "--headers",
            "Content-Type=application/json",
            "--body",
            f"@{body}",
        )
    finally:
        os.unlink(body)
    assert out.get("choices"), f"no choices in response: {str(out)[:200]}"
    return f"{dep} answered"


def search() -> str:
    return az("search", "service", "show", "-g", need("AZ_RESOURCE_GROUP"), "-n", need("AZ_SEARCH_NAME"))["name"]


def cosmos() -> str:
    c = az("cosmosdb", "show", "-g", need("AZ_RESOURCE_GROUP"), "-n", need("AZ_COSMOS_NAME"))
    assert c["kind"] == "GlobalDocumentDB", f"unexpected kind {c['kind']}"
    return c["documentEndpoint"]


def storage() -> str:
    return az("storage", "account", "show", "-g", need("AZ_RESOURCE_GROUP"), "-n", need("AZ_STORAGE_NAME"))[
        "primaryEndpoints"
    ]["blob"]


def keyvault() -> str:
    return az("keyvault", "show", "-g", need("AZ_RESOURCE_GROUP"), "-n", need("AZ_KEYVAULT_NAME"))["properties"][
        "vaultUri"
    ]


def identity() -> str:
    return az("identity", "show", "-g", need("AZ_RESOURCE_GROUP"), "-n", ENV.get("AZ_IDENTITY_NAME", "id-codeguard"))[
        "principalId"
    ]


def roles() -> str:
    pid = identity()
    have = {a["roleDefinitionName"] for a in az("role", "assignment", "list", "--assignee", pid, "--all")}
    missing = [r for r in ROLES if r not in have]
    assert not missing, f"missing roles: {missing}"
    cos = az(
        "cosmosdb", "sql", "role", "assignment", "list", "-g", need("AZ_RESOURCE_GROUP"), "-a", need("AZ_COSMOS_NAME")
    )
    assert any(x.get("principalId") == pid for x in cos), "no Cosmos data-plane role assignment for id-codeguard"
    return f"{len(ROLES)} Azure roles + Cosmos data role"


def _apps() -> list[dict]:
    return az("containerapp", "list", "-g", need("AZ_RESOURCE_GROUP"))


def apps() -> str:
    by = {a["name"]: a for a in _apps()}
    missing = [n for n in APPS if n not in by]
    assert not missing, f"missing container apps: {missing}"
    bad = [
        n
        for n in APPS
        if by[n]["properties"]["provisioningState"] != "Succeeded"
        or by[n]["properties"].get("runningStatus", {}).get("runningState", "Running") != "Running"
    ]
    assert not bad, f"not Succeeded/Running: {bad}"
    tags = {n: by[n]["properties"]["template"]["containers"][0]["image"].rsplit(":", 1)[-1] for n in APPS}
    assert all(t and t != "latest" for t in tags.values()), f"images must carry a git sha tag, got {tags}"
    return f"{len(APPS)} apps Running, tags {sorted(set(tags.values()))}"


def ingress() -> str:
    by = {a["name"]: a for a in _apps()}
    for n in APPS:
        ing = by[n]["properties"]["configuration"].get("ingress") or {}
        want = n == "orchestrator"
        assert bool(ing.get("external")) == want, f"{n}: ingress external={ing.get('external')} (expected {want})"
    fqdn = by["orchestrator"]["properties"]["configuration"]["ingress"]["fqdn"]
    with urllib.request.urlopen(f"https://{fqdn}/health", timeout=30) as r:  # noqa: S310 (our own https URL)
        assert json.loads(r.read()).get("status") == "UP", "orchestrator /health not UP"
    return f"orchestrator https://{fqdn} UP; 8 internal apps have external=false"


CHECKS = {
    "rg": rg,
    "registry": registry,
    "workspace": workspace,
    "environment": environment,
    "openai": openai,
    "chat-call": chat_call,
    "search": search,
    "cosmos": cosmos,
    "storage": storage,
    "keyvault": keyvault,
    "identity": identity,
    "roles": roles,
    "apps": apps,
    "ingress": ingress,
}


def main() -> int:
    names = sys.argv[1:]
    if not names or any(n not in CHECKS for n in names):
        print(__doc__)
        return 2
    failed = 0
    for n in names:
        try:
            print(f"PASS {n}: {CHECKS[n]()}")
        except (RuntimeError, AssertionError, KeyError, OSError, ValueError, subprocess.SubprocessError) as e:
            failed += 1
            print(f"FAIL {n}: {e}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
