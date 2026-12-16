"""D19: zip upload, run list, report download and the static UI (no Azure, no network)."""

import io
import json
import re
import stat
import zipfile
from pathlib import Path

import pytest

from common.http import ApiError
from services.orchestrator import uploads
from services.orchestrator.uploads import extract_zip, repo_name

STATIC = Path(__file__).resolve().parents[1] / "static"


def make_zip(files: dict[str, str | bytes], symlink: str | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(info, "/etc/passwd")
    return buf.getvalue()


# ---------------------------------------------------------------- extraction
def test_UI_001_extract_strips_single_top_folder_skips_junk_and_returns_upload_url(tmp_path):
    data = make_zip(
        {"proj/app/a.py": "x = 1\n", "proj/README.md": "hi", "proj/.git/config": "junk", "proj/__pycache__/a.pyc": "b"}
    )
    out = extract_zip(data, tmp_path, 5, "My Proj.zip")
    root = tmp_path / out["upload_id"]
    assert out["repo_url"] == f"upload://{out['upload_id']}" and out["name"] == "My-Proj" and out["file_count"] == 2
    assert (
        (root / "app" / "a.py").read_text() == "x = 1\n"
        and (root / "README.md").exists()
        and not (root / ".git").exists()
    )


@pytest.mark.parametrize("name", ["../evil.py", "a/../../evil.py", "/abs/evil.py", "C:/evil.py"])
def test_UI_002_zip_slip_and_absolute_paths_reject_the_whole_archive(tmp_path, name):
    with pytest.raises(ApiError) as e:
        extract_zip(make_zip({"ok.py": "1", name: "boom"}), tmp_path, 5)
    assert e.value.status == 422 and list(tmp_path.iterdir()) == []  # nothing left behind


def test_UI_002_symlinks_non_zip_empty_and_oversized_uploads_are_rejected(tmp_path):
    with pytest.raises(ApiError, match="symbolic"):
        extract_zip(make_zip({"a.py": "1"}, symlink="link"), tmp_path, 5)
    with pytest.raises(ApiError, match="valid zip"):
        extract_zip(b"not a zip", tmp_path, 5)
    with pytest.raises(ApiError, match="no files"):
        extract_zip(make_zip({".git/x": "1"}), tmp_path, 5)
    with pytest.raises(ApiError) as e:
        extract_zip(b"0" * (2 * 1024 * 1024), tmp_path, 1)
    assert e.value.status == 413


def test_UI_002_zip_bomb_is_rejected_by_unpacked_size(tmp_path, monkeypatch):
    monkeypatch.setattr(uploads, "MAX_UNPACKED_FACTOR", 1)
    with pytest.raises(ApiError, match="too much data"):
        extract_zip(make_zip({"big.txt": "0" * (3 * 1024 * 1024)}), tmp_path, 1)
    assert list(tmp_path.iterdir()) == []


def test_UI_001_repo_name_is_sanitised():
    assert (
        repo_name("../../Shop App (v2).zip") == "Shop-App-v2"
        and repo_name(None) == "upload"
        and repo_name("***") == "upload"
    )


# ---------------------------------------------------------------- endpoints
def test_UI_003_upload_endpoint_needs_key_and_returns_an_upload_url(env, tmp_path):
    c = env.api(tmp_path, uploads_dir=str(tmp_path / "up"), upload_max_mb=1)
    z = make_zip({"p/a.py": "x=1"})
    assert c.post("/uploads", content=z).status_code == 401
    r = c.post("/uploads", content=z, headers={**env.DEV, "X-Filename": "demo.zip"})
    assert r.status_code == 201 and r.json()["repo_url"].startswith("upload://") and r.json()["name"] == "demo"
    assert (tmp_path / "up" / r.json()["upload_id"] / "a.py").is_file()
    big = c.post("/uploads", content=b"0" * (2 * 1024 * 1024), headers=env.DEV)
    assert big.status_code == 413 and big.json()["error"]["code"] == "VALIDATION_ERROR"
    bad = c.post("/uploads", content=b"nope", headers=env.DEV)
    assert bad.status_code == 422


def test_UI_004_upload_scan_uses_upload_name_as_the_repository(env, tmp_path):
    c = env.api(tmp_path)
    sid = c.post(
        "/scans",
        json={
            "repo_url": "upload://" + "a" * 8 + "-1111-4111-8111-" + "b" * 12,
            "ref": "upload",
            "name": "Shop App.zip",
        },
        headers=env.DEV,
    ).json()["scan_id"]
    assert c.get(f"/scans/{sid}", headers=env.DEV).json()["repository"] == "upload/Shop-App"


def test_UI_005_list_scans_newest_first_filters_by_mode_and_hides_internal_docs(env, tmp_path):
    c = env.api(tmp_path)
    a = c.post("/scans", json={"repo_url": "https://github.com/o/a"}, headers=env.DEV).json()["scan_id"]
    b = env.svc.start_pr("o/b", 7, "abc123", "https://github.com/o/b.git", "feature")
    assert c.get("/scans").status_code == 401
    items = c.get("/scans", headers=env.DEV).json()["items"]
    assert [i["scan_id"] for i in items] == [b, a] and items[0]["pr_number"] == 7 and "report_links" in items[0]
    assert [i["scan_id"] for i in c.get("/scans?mode=pr", headers=env.DEV).json()["items"]] == [b]
    assert len(c.get("/scans?limit=1", headers=env.DEV).json()["items"]) == 1
    assert c.get("/scans?limit=0", headers=env.DEV).status_code == 422


def test_UI_006_report_download_serves_local_files_with_a_sandbox_csp_and_404s_otherwise(env, tmp_path):
    c = env.api(tmp_path)
    sid = env.svc.start_scan("https://github.com/o/r")
    folder = tmp_path / "reports" / sid
    folder.mkdir(parents=True)
    (folder / "report.json").write_text(json.dumps({"findings": []}), encoding="utf-8")
    (folder / "report.html").write_text("<h1>r</h1>", encoding="utf-8")
    links = {k: f"file:///x/{k}" for k in ("html", "pdf", "json")}
    env.svc.runs.update(sid, report_links=links)
    r = c.get(f"/scans/{sid}/report/json", headers=env.DEV)
    assert r.status_code == 200 and r.json() == {"findings": []}
    h = c.get(f"/scans/{sid}/report/html", headers=env.DEV)
    assert "sandbox" in h.headers["content-security-policy"] and h.headers["content-type"].startswith("text/html")
    assert c.get(f"/scans/{sid}/report/pdf", headers=env.DEV).status_code == 404  # file missing
    assert c.get(f"/scans/{sid}/report/exe", headers=env.DEV).status_code == 404
    assert c.get(f"/scans/{sid}/report/json").status_code == 401
    assert c.get("/scans/nope/report/json", headers=env.DEV).status_code == 404
    env.svc.runs.update(sid, report_links={"json": "https://blob.example/x?sas=1"})  # blob backend: redirect
    assert c.get(f"/scans/{sid}/report/json", headers=env.DEV, follow_redirects=False).status_code in (302, 307)


def test_UI_006_report_path_cannot_be_steered_by_the_scan_id(env, tmp_path):
    c = env.api(tmp_path)
    assert c.get("/scans/..%2F..%2Fetc/report/json", headers=env.DEV).status_code == 404


# ---------------------------------------------------------------- static UI
def test_UI_007_ui_is_served_without_a_key_with_a_strict_csp_and_no_secrets(env, tmp_path):
    c = env.api(tmp_path)
    idx = c.get("/")
    assert (
        idx.status_code == 200
        and "CodeGuardian" in idx.text
        and "script-src 'self'" in idx.headers["content-security-policy"]
    )
    assert c.get("/ui/app.js").headers["content-type"].startswith("text/javascript")
    assert c.get("/ui/style.css").status_code == 200 and c.get("/ui/secret.txt").status_code == 404
    assert c.get("/ui/..%2Fapp.py").status_code == 404
    for secret in (env.cfg.api_key, env.cfg.reviewer_key, env.cfg.internal_api_key, env.cfg.webhook_secret):
        assert secret not in idx.text


def test_UI_007_page_has_no_inline_script_and_the_script_never_uses_innerhtml():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert not re.search(r"<script(?![^>]*\bsrc=)", html) and " onclick=" not in html and "<style" not in html
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(", js)


def test_UI_008_restart_marks_unfinished_runs_failed_but_keeps_runs_awaiting_review(env, tmp_path):
    env.api(tmp_path)
    a = env.svc.start_scan("https://github.com/o/a")
    b = env.svc.start_scan("https://github.com/o/b")
    c = env.svc.start_scan("https://github.com/o/c")
    env.svc.runs.update(a, status="running")
    env.svc.runs.update(b, status="awaiting_review")
    env.svc.runs.update(c, status="completed")
    assert env.svc.recover_interrupted() == 1
    assert [env.svc.view(x)["status"] for x in (a, b, c)] == ["failed", "awaiting_review", "completed"]
    assert "interrupted" in env.svc.view(a)["errors"][-1] and env.svc.recover_interrupted() == 0


def test_UI_009_pr_comment_links_to_the_ui_when_public_url_is_set_and_local_reports_are_file_urls(env, tmp_path):
    env.api(tmp_path, public_url="https://cg.example.com/")
    sid = env.svc.start_pr("o/r", 3, "abc123", "https://github.com/o/r.git", "feature")
    bodies = [kw["body"] for name, kw in env.tools.gh_calls if name in ("submit_review", "post_comment")]
    assert bodies and all(f"https://cg.example.com/#scan={sid}" in b and "file:///" not in b for b in bodies)
    assert env.svc.view(sid)["report_links"]["html"].startswith("file:///")  # the run record keeps the real links


def test_UI_009_without_public_url_the_local_file_link_is_kept(env, tmp_path):
    env.api(tmp_path)
    env.svc.start_pr("o/r", 4, "abc123", "https://github.com/o/r.git", "feature")
    assert any("file:///r/report.html" in kw["body"] for name, kw in env.tools.gh_calls if name == "post_comment")


def test_UI_010_demo_scan_seeds_the_bundled_repo_and_scans_it_as_upload_seeded_repo(env, tmp_path):
    up = tmp_path / "up"
    c = env.api(tmp_path, uploads_dir=str(up))
    assert c.post("/scans/demo").status_code == 401
    r = c.post("/scans/demo", headers=env.DEV)
    assert r.status_code == 202
    seeded = next(up.iterdir())
    assert (seeded / "shopmate" / "users.py").is_file() and (seeded / "requirements.txt").is_file()
    assert not list(seeded.rglob("__pycache__"))
    v = c.get(f"/scans/{r.json()['scan_id']}", headers=env.DEV).json()
    assert v["repository"] == "upload/seeded_repo" and v["mode"] == "full"
    again = c.post("/scans/demo", headers=env.DEV)  # each click is a fresh copy, memory stays per repository name
    assert again.status_code == 202 and len(list(up.iterdir())) == 2


def test_UI_010_demo_scan_404s_when_the_folder_is_not_bundled(env, tmp_path, monkeypatch):
    from services.orchestrator import app as app_module

    monkeypatch.setattr(app_module, "DEMO_REPO", tmp_path / "missing")
    c = env.api(tmp_path, uploads_dir=str(tmp_path / "up"))
    assert c.post("/scans/demo", headers=env.DEV).status_code == 404


def test_UI_010_the_page_has_the_demo_button_and_the_image_bundles_the_seeded_repo():
    assert 'id="demoBtn"' in (STATIC / "index.html").read_text(encoding="utf-8")
    docker = (STATIC.parent / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY evaluation/seeded_repo ./evaluation/seeded_repo" in docker
