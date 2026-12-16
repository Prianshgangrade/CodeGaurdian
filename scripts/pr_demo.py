"""Offline pull-request demo: the real webhook -> orchestrator -> github-mcp -> repo-mcp -> agents -> PR gate path,
against a small local stand-in for the GitHub API. No GitHub account, App or tunnel needed. The model call is still real.

    python scripts/pr_demo.py            # three PRs (SQL injection, clean change, lint only) + a reviewer override
    python scripts/pr_demo.py --keep     # leave the stack and the mock running afterwards (UI on http://localhost:8300)

What it starts (all on localhost, state under .work/pr_demo/): mock GitHub :8200, repo-mcp :8301, analysis-mcp :8302,
github-mcp :8303 (GITHUB_API_URL -> the mock, a throw-away RSA key), orchestrator :8300 (+ the web UI).
Needs the root .venv, the Azure OpenAI settings in .env, and a RAG index at .work/rag (python -m rag.ingest) for citations.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from evaluation.pipeline import split_patch  # noqa: E402

DEMO = ROOT / ".work" / "pr_demo"
PORTS = {"mock": 8200, "orch": 8300, "repo": 8301, "analysis": 8302, "github": 8303}
CASES = [("01", "demo/shop-sqli"), ("07", "demo/shop-clean"), ("08", "demo/shop-lint")]


# ------------------------------------------------------------------------------------------------ mock GitHub API
def mock_app(prs: dict, log: list) -> FastAPI:
    app = FastAPI()
    counter = {"n": 100}

    def nid() -> int:
        counter["n"] += 1
        return counter["n"]

    @app.post("/app/installations/{iid}/access_tokens")
    async def token(iid: str, request: Request):
        assert request.headers["authorization"].startswith("Bearer ey")  # a real RS256 app JWT
        return {"token": "mock-installation-token", "expires_at": "2099-01-01T00:00:00Z"}

    @app.get("/repos/{owner}/{repo}/pulls/{n}")
    async def pull(owner: str, repo: str, n: int, request: Request):
        pr = prs[(f"{owner}/{repo}", n)]
        if "diff" in request.headers.get("accept", ""):
            return PlainTextResponse(pr["diff"])
        return {"head": {"sha": pr["head_sha"], "ref": "feature", "repo": {"clone_url": pr["clone_url"]}},
                "base": {"sha": pr["base_sha"], "ref": "main"}}  # fmt: skip

    @app.get("/repos/{owner}/{repo}/pulls/{n}/files")
    async def files(owner: str, repo: str, n: int, page: int = 1):
        return prs[(f"{owner}/{repo}", n)]["files"] if page == 1 else []

    @app.post("/repos/{owner}/{repo}/check-runs")
    async def create_check(owner: str, repo: str, request: Request):
        body = await request.json()
        cid = nid()
        log.append({"type": "check_run_created", "repo": f"{owner}/{repo}", "id": cid, "status": body["status"]})
        return {"id": cid}

    @app.patch("/repos/{owner}/{repo}/check-runs/{cid}")
    async def update_check(owner: str, repo: str, cid: int, request: Request):
        body = await request.json()
        log.append({"type": "check_run_updated", "repo": f"{owner}/{repo}", "id": cid, "conclusion": body.get("conclusion"),
                    "title": body["output"]["title"], "annotations": len(body["output"]["annotations"])})  # fmt: skip
        return {"id": cid}

    @app.post("/repos/{owner}/{repo}/pulls/{n}/reviews")
    async def review(owner: str, repo: str, n: int, request: Request):
        body = await request.json()
        log.append(
            {"type": "review", "repo": f"{owner}/{repo}", "pr": n, "event": body["event"], "body": body["body"][:300]}
        )
        return {"id": nid()}

    @app.post("/repos/{owner}/{repo}/issues/{n}/comments")
    async def comment(owner: str, repo: str, n: int, request: Request):
        body = await request.json()
        log.append({"type": "comment", "repo": f"{owner}/{repo}", "pr": n, "body": body["body"][:300]})
        return {"id": nid()}

    return app


# ------------------------------------------------------------------------------------------------ demo repositories
def rmtree(path: Path) -> None:
    """shutil.rmtree that also removes git's read-only object files on Windows."""

    def _force(func, p, _exc):
        os.chmod(p, 0o700)
        func(p)

    shutil.rmtree(path, onexc=_force) if path.exists() else None


def git(repo: Path, *args: str) -> str:
    r = subprocess.run(["git", "-c", "user.name=demo", "-c", "user.email=demo@example.com", *args], cwd=repo,
                       capture_output=True, text=True, check=True)  # fmt: skip
    return r.stdout.strip()


def build_pr(case_no: str, repo_name: str) -> tuple[dict, dict]:
    """A git repo with `main` = evaluation/pr_base and one commit on top = the case's changes. Returns (pr data, case meta)."""
    case = ROOT / "evaluation" / "pr_cases" / case_no
    meta = json.loads((case / "case.json").read_text(encoding="utf-8"))
    repo = DEMO / "repos" / repo_name.replace("/", "-")
    rmtree(repo)
    shutil.copytree(ROOT / "evaluation" / "pr_base", repo)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "uploadpack.allowAnySHA1InWant", "true")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    base_sha = git(repo, "rev-parse", "HEAD")
    if (case / "files").exists():
        shutil.copytree(case / "files", repo, dirs_exist_ok=True)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", meta["name"])
    patch = (case / "diff.patch").read_text(encoding="utf-8")
    per_file = split_patch(patch)
    files = [{"filename": f, "status": "modified", "additions": 1, "deletions": 0, "patch": per_file.get(f)} for f in meta["changed_files"]]  # fmt: skip
    return {"head_sha": git(repo, "rev-parse", "HEAD"), "base_sha": base_sha, "clone_url": str(repo), "files": files,
            "diff": patch}, meta  # fmt: skip


# ------------------------------------------------------------------------------------------------ stack
def rsa_pem() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


def start_stack(env_extra: dict[str, str]) -> list[subprocess.Popen]:
    procs = []
    logs = DEMO / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    for name, port, module in (("repo", PORTS["repo"], "mcp_servers.repo_mcp.server"),
                               ("analysis", PORTS["analysis"], "mcp_servers.analysis_mcp.server"),
                               ("github", PORTS["github"], "mcp_servers.github_mcp.server"),
                               ("orch", PORTS["orch"], "services.orchestrator.main")):  # fmt: skip
        env = {**os.environ, **env_extra, "PORT": str(port)}
        if name == "repo":
            env["ALLOW_LOCAL_CLONE"] = "true"  # the demo PR heads are local git folders
        procs.append(subprocess.Popen([sys.executable, "-m", module], cwd=ROOT, env=env,
                                      stdout=(logs / f"{name}.log").open("w"), stderr=subprocess.STDOUT))  # fmt: skip
    for port in (PORTS["repo"], PORTS["analysis"], PORTS["github"], PORTS["orch"]):
        for _ in range(60):
            try:
                if httpx.get(f"http://localhost:{port}/health", timeout=2).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(1)
        else:
            raise SystemExit(f"service on :{port} did not start; see {logs}")
    return procs


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keep", action="store_true", help="leave everything running at the end (Ctrl-C to stop)")
    args = ap.parse_args()

    rmtree(DEMO)
    work = DEMO / "work"
    (work / "rag").mkdir(parents=True)
    if (ROOT / ".work" / "rag").exists():
        shutil.copytree(ROOT / ".work" / "rag", work / "rag", dirs_exist_ok=True)

    prs: dict = {}
    expected: dict[tuple[str, int], str] = {}
    for case_no, repo_name in CASES:
        data, meta = build_pr(case_no, repo_name)
        prs[(repo_name, 1)] = data
        expected[(repo_name, 1)] = meta["expected_decision"]
    log: list[dict] = []
    mock = uvicorn.Server(uvicorn.Config(mock_app(prs, log), port=PORTS["mock"], log_level="warning"))
    threading.Thread(target=mock.run, daemon=True).start()

    keys = {k: secrets.token_hex(16) for k in ("INTERNAL_API_KEY", "API_KEY", "REVIEWER_KEY", "WEBHOOK_SECRET")}
    env = {**keys, "WORK_DIR": str(work), "STORE_BACKEND": "local", "RAG_BACKEND": "local", "REPORT_BACKEND": "local",
           "AGENT_MODE": "inprocess", "PROMPT_VERSION": "v2", "VALIDATOR_WORKERS": "8", "PR_TIMEOUT_SECONDS": "600",
           "REPO_MCP_URL": f"http://localhost:{PORTS['repo']}/mcp", "ANALYSIS_MCP_URL": f"http://localhost:{PORTS['analysis']}/mcp",
           "GITHUB_MCP_URL": f"http://localhost:{PORTS['github']}/mcp", "GITHUB_API_URL": f"http://localhost:{PORTS['mock']}",
           "PUBLIC_URL": f"http://localhost:{PORTS['orch']}", "GITHUB_APP_ID": "12345", "GITHUB_INSTALLATION_ID": "67890", "GITHUB_PRIVATE_KEY": rsa_pem()}  # fmt: skip
    procs = start_stack(env)
    base = f"http://localhost:{PORTS['orch']}"
    dev = {"X-API-Key": keys["API_KEY"]}
    ok = True
    try:
        sent = {}
        for (repo, num), data in prs.items():
            payload = {"action": "opened", "repository": {"full_name": repo},
                       "pull_request": {"number": num, "head": {"sha": data["head_sha"], "ref": "feature",
                                                                "repo": {"clone_url": data["clone_url"]}}}}  # fmt: skip
            body = json.dumps(payload).encode()
            bad = httpx.post(
                f"{base}/webhooks/github",
                content=body,
                headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": "sha256=00"},
            )
            assert bad.status_code == 401, "a webhook with a wrong signature must be rejected"
            r = httpx.post(f"{base}/webhooks/github", content=body, timeout=60, headers={
                "X-GitHub-Event": "pull_request", "X-GitHub-Delivery": f"demo-{repo}", "X-Hub-Signature-256": sign(keys["WEBHOOK_SECRET"], body)})  # fmt: skip
            print(f"webhook {repo}#{num}: {r.status_code} {r.json()}")
            sent[(repo, num)] = r.json()["scan_id"]
        dup = httpx.post(f"{base}/webhooks/github", content=body, headers={"X-GitHub-Event": "pull_request", "X-GitHub-Delivery": f"demo-{repo}", "X-Hub-Signature-256": sign(keys["WEBHOOK_SECRET"], body)})  # fmt: skip
        print("same delivery again ->", dup.json())

        deadline, views = time.time() + 900, {}
        while time.time() < deadline and len(views) < len(sent):
            for key, sid in sent.items():
                v = httpx.get(f"{base}/scans/{sid}", headers=dev).json()
                if v["status"] in ("completed", "failed", "awaiting_review"):
                    views[key] = v
            time.sleep(5)

        print("\nPR                  expected               gate decision          run status        check run")
        for key in sent:
            v = views.get(key, {"status": "timeout", "decision": None})
            checks = [e for e in log if e["type"] == "check_run_updated" and e["repo"] == key[0]]
            concl = checks[-1]["conclusion"] if checks else "-"
            good = v["decision"] == expected[key]
            ok &= good
            print(
                f"{key[0]}#{key[1]:<3} {expected[key]:<22} {str(v['decision']):<22} {v['status']:<17} {concl} {'OK' if good else 'MISMATCH'}"
            )

        blocked = [(k, views[k]) for k in views if views[k]["decision"] == "BLOCK"]
        for key, v in blocked:
            assert v["status"] == "awaiting_review", v
            r = httpx.post(
                f"{base}/scans/{v['scan_id']}/override",
                headers={"X-API-Key": keys["REVIEWER_KEY"], "X-User": "demo-reviewer"},
                json={"decision": "approve", "reason": "demo: accepted risk"},
                timeout=120,
            )
            assert r.status_code == 200, r.text
            final = {}
            for _ in range(60):  # the override resumes the run in the background
                final = httpx.get(f"{base}/scans/{v['scan_id']}", headers=dev).json()
                if final["status"] != "running":
                    break
                time.sleep(2)
            last = [e for e in log if e["type"] == "check_run_updated" and e["repo"] == key[0]][-1]
            good = final["status"] == "completed" and final["overridden"] is True and last["conclusion"] == "success"
            ok &= good
            print(
                f"\nreviewer override on {key[0]}#{key[1]}: run {final['status']}, overridden={final['overridden']}, check run now '{last['conclusion']}' {'OK' if good else 'MISMATCH'}"
            )
        print("\nWhat GitHub would have received:")
        for e in log:
            print(" ", json.dumps(e)[:230])
        print("\nPR DEMO", "PASSED" if ok else "FAILED")
        if args.keep:
            print(
                f"\nUI: {base}   API key: {keys['API_KEY']}   reviewer key: {keys['REVIEWER_KEY']}   (Ctrl-C to stop)"
            )
            while True:
                time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        for p in procs:
            p.terminate()
        mock.should_exit = True
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
