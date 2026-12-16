"""Zip upload handling (D19): validate and extract an uploaded repository archive into UPLOADS_DIR/<uuid>/.

Pure Python (zipfile), no process is spawned and nothing in the archive is executed. repo-mcp later copies the folder
into a scan workspace via the `upload://<uuid>` repo_url. Fails closed: any unsafe entry rejects the whole archive.
"""

from __future__ import annotations

import io
import re
import shutil
import stat
import uuid
import zipfile
from pathlib import Path, PurePosixPath

from common.http import ApiError

MAX_FILES = 5000
MAX_UNPACKED_FACTOR = 4  # uncompressed size may be at most this many times the upload limit (zip-bomb guard)
SKIP_PARTS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _bad(msg: str) -> ApiError:
    return ApiError(422, "VALIDATION_ERROR", msg, [{"field": "body", "issue": msg}])


def repo_name(filename: str | None) -> str:
    base = (filename or "upload").replace("\\", "/").rsplit("/", 1)[-1]
    base = re.sub(r"\.zip$", "", base, flags=re.I)
    return NAME_RE.sub("-", base).strip("-.")[:60] or "upload"


def _clean(name: str) -> PurePosixPath | None:
    """Normalised relative path of a zip entry, or None to skip it; raises ApiError for unsafe names."""
    n = name.replace("\\", "/")
    if n.endswith("/"):
        return None
    p = PurePosixPath(n)
    if p.is_absolute() or re.match(r"^[A-Za-z]:", n) or ".." in p.parts:
        raise _bad(f"unsafe path in archive: {name!r}")
    if any(part in SKIP_PARTS for part in p.parts):
        return None
    return p


def extract_zip(data: bytes, uploads_dir: str | Path, max_mb: int, filename: str | None = None) -> dict:
    """Extract `data` (a zip) to uploads_dir/<uuid>/. Returns {upload_id, repo_url, name, file_count, size_bytes}."""
    if len(data) > max_mb * 1024 * 1024:
        raise ApiError(
            413, "VALIDATION_ERROR", f"upload exceeds {max_mb} MB", [{"field": "body", "issue": "too large"}]
        )
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as e:
        raise _bad("body is not a valid zip archive") from e
    entries = []
    for info in zf.infolist():
        mode = info.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise _bad(f"symbolic links are not allowed: {info.filename!r}")
        rel = _clean(info.filename)
        if rel is not None:
            entries.append((info, rel))
    if not entries:
        raise _bad("archive contains no files")
    if len(entries) > MAX_FILES:
        raise _bad(f"archive has more than {MAX_FILES} files")
    if sum(i.file_size for i, _ in entries) > max_mb * 1024 * 1024 * MAX_UNPACKED_FACTOR:
        raise _bad("archive unpacks to too much data")
    tops = {rel.parts[0] for _, rel in entries}  # GitHub-style zips wrap everything in one folder: strip it
    strip = len(tops) == 1 and all(len(rel.parts) > 1 for _, rel in entries)

    upload_id = str(uuid.uuid4())
    root = Path(uploads_dir).resolve() / upload_id
    root.mkdir(parents=True)
    try:
        total = 0
        for info, rel in entries:
            parts = rel.parts[1:] if strip else rel.parts
            dst = root.joinpath(*parts).resolve()
            if root not in dst.parents:
                raise _bad(f"unsafe path in archive: {info.filename!r}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(dst, "wb") as out:
                n = 0
                while chunk := src.read(65536):
                    n += len(chunk)
                    total += len(chunk)
                    if total > max_mb * 1024 * 1024 * MAX_UNPACKED_FACTOR:  # header sizes can lie
                        raise _bad("archive unpacks to too much data")
                    out.write(chunk)
    except Exception:
        shutil.rmtree(root, ignore_errors=True)
        raise
    return {
        "upload_id": upload_id,
        "repo_url": f"upload://{upload_id}",
        "name": repo_name(filename),
        "file_count": len(entries),
        "size_bytes": total,
    }


def seed_demo(src: str | Path, uploads_dir: str | Path, name: str = "seeded_repo") -> dict:
    """Copy the bundled demo repository (the seeded repo with planted defects) into UPLOADS_DIR/<uuid>/, like an upload."""
    src = Path(src)
    if not src.is_dir():
        raise ApiError(404, "NOT_FOUND", "the demo repository is not available on this server")
    upload_id = str(uuid.uuid4())
    root = Path(uploads_dir).resolve() / upload_id
    count = total = 0
    for p in sorted(src.rglob("*")):
        rel = p.relative_to(src)
        if p.is_symlink() or not p.is_file() or any(part in SKIP_PARTS for part in rel.parts):
            continue
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p, dst)
        count += 1
        total += p.stat().st_size
    return {
        "upload_id": upload_id,
        "repo_url": f"upload://{upload_id}",
        "name": name,
        "file_count": count,
        "size_bytes": total,
    }
