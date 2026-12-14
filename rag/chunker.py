"""Markdown knowledge documents -> chunks (context/04 section 12).

Documents have front matter (`---` / `key: value` / `---`) and `##` sections. A section may carry its own metadata in an HTML
comment on the line after its heading: `<!-- cwe_id: CWE-89; owasp_id: A03:2021 Injection; source: ...; mandatory: true -->`
(overrides the file front matter). A section up to MAX_TOKENS is ONE chunk (one chunk per weakness / rule / pattern); a longer
section is cut into WINDOW_TOKENS windows with OVERLAP_TOKENS overlap (12 %). The heading path is kept at the top of every chunk.

Tokens are approximated as regex words/punctuation marks (`\\w+|[^\\w\\s]`), close enough to BPE counts for sizing.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

TOKEN_RE = re.compile(r"\w+|[^\w\s]")
MAX_TOKENS = 800
WINDOW_TOKENS = 700
OVERLAP_TOKENS = 84  # 12 % of the window
META_FIELDS = ("source", "topic", "language", "cwe_id", "owasp_id")
_COMMENT_RE = re.compile(r"^<!--\s*(.*?)\s*-->\s*$")


def count_tokens(text: str) -> int:
    return len(TOKEN_RE.findall(text))


def parse_pairs(text: str, sep: str = "\n") -> dict[str, str]:
    out: dict[str, str] = {}
    for part in text.split(sep):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def parse_front_matter(text: str) -> tuple[dict[str, str], str]:
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end != -1:
            return parse_pairs(text[3:end].strip("\n")), text[end + 4 :].lstrip("\n")
    return {}, text


def split_sections(body: str) -> list[dict]:
    """[{heading, title, meta, text}] for each `## ` section (text before the first `## ` is ignored except the `# ` title)."""
    title, sections, cur = "", [], None
    for line in body.splitlines():
        if line.startswith("# ") and not title:
            title = line[2:].strip()
        elif line.startswith("## "):
            cur = {"heading": line[3:].strip(), "meta": {}, "lines": []}
            sections.append(cur)
        elif cur is not None:
            if not cur["lines"] and not cur["meta"] and _COMMENT_RE.match(line.strip()):
                cur["meta"] = parse_pairs(_COMMENT_RE.match(line.strip()).group(1), ";")
            else:
                cur["lines"].append(line)
    return [
        {"heading": s["heading"], "title": title, "meta": s["meta"], "text": "\n".join(s["lines"]).strip()}
        for s in sections
    ]


def _windows(text: str) -> list[str]:
    toks = list(TOKEN_RE.finditer(text))
    if len(toks) <= MAX_TOKENS:
        return [text]
    out, step, i = [], WINDOW_TOKENS - OVERLAP_TOKENS, 0
    while True:
        j = min(i + WINDOW_TOKENS, len(toks))
        out.append(text[toks[i].start() : toks[j - 1].end()])
        if j == len(toks):
            return out
        i += step


def chunk_id(source: str, index: int) -> str:
    return hashlib.sha1(f"{source}#{index}".encode()).hexdigest()


def chunk_document(text: str, doc_name: str = "") -> list[dict]:
    """Chunk dicts with the security-kb fields (id, content, source, topic, language, cwe_id, owasp_id, mandatory) + heading."""
    front, body = parse_front_matter(text)
    chunks: list[dict] = []
    for sec in split_sections(body):
        meta = {**front, **sec["meta"]}
        path = f"{sec['title']} > {sec['heading']}" if sec["title"] else sec["heading"]
        for piece in _windows(sec["text"]):
            source = meta.get("source", doc_name)
            chunks.append(
                {
                    "id": chunk_id(f"{doc_name}|{source}|{sec['heading']}", len(chunks)),
                    "content": f"{path}\n\n{piece}",
                    "heading": sec["heading"],
                    "source": source,
                    "topic": meta.get("topic", ""),
                    "language": meta.get("language", "general"),
                    "cwe_id": meta.get("cwe_id") or None,
                    "owasp_id": meta.get("owasp_id") or None,
                    "mandatory": meta.get("mandatory", "false").strip().lower() == "true",
                    "kind": meta.get("kind", ""),
                }
            )
    return chunks


def chunk_file(path: Path) -> list[dict]:
    return chunk_document(path.read_text(encoding="utf-8"), doc_name=path.name)
