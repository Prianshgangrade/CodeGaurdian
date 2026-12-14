# 03 — Data Models

## 1. Finding (shared schema, `common/models.py`)

Pydantic v2. The first 16 fields are the capstone §4.2 schema **unchanged**; the last five are optional extensions with defaults (so spec-shaped JSON still validates).

```python
class Category(str, Enum):
    VULNERABILITY = "vulnerability"
    BUG = "bug"
    CODE_SMELL = "code_smell"
    ERROR = "error"


class Severity(str, Enum):
    CRITICAL = "critical"
    MAJOR = "major"
    MINOR = "minor"
    INFO = "info"


class Finding(BaseModel):
    id: str  # "tmp-<8hex>" until report-agent assigns "CG-0001"
    category: Category
    severity: Severity
    title: str
    file_path: str  # relative to repo root, posix slashes
    start_line: int  # >= 1
    end_line: int  # >= start_line
    evidence: str  # EXACT code snippet from the repo at those lines (secrets masked)
    explanation: str
    rule_id: str | None = None  # e.g. "B608", "python.lang.security...", "F821"
    cwe: str | None = None  # "CWE-89"  (regex ^CWE-\d{1,5}$)
    owasp: str | None = None  # "A03:2021 Injection"  (regex ^A(0[1-9]|10):2021\b)
    suggested_fix: str  # non-empty
    confidence: float = 0.0  # 0..1, set by validator
    validated: bool = False
    # extensions
    fingerprint: str | None = None  # §2
    origin: Literal["static", "llm"] = "static"
    justification: str = ""  # validator's short reasoning
    citations: list[str] = []  # RAG source titles/URLs used in the explanation
    status: Literal["new", "existing"] | None = None  # set by report-agent
```
Validation: `end_line >= start_line`; `file_path` not absolute and no `..`; `cwe`/`owasp` regexes when present; `severity`/`category` only the enum values.

Numeric `id` format `CG-\d{4}` assigned by report-agent, ordered by severity (critical→info), then `file_path`, then `start_line`.

## 2. Fingerprint (`common/fingerprint.py`)

`fingerprint = sha256( key + "|" + file_path + "|" + sha256(normalised_evidence) )[:16]` (hex), where
- `key = rule_id or cwe or category.value`
- `normalised_evidence` = evidence with every whitespace run collapsed to one space, stripped, **not** lower-cased, line numbers excluded.
So moving code or reformatting indentation keeps the fingerprint; changing the code changes it.

## 3. ScanState (LangGraph, `services/orchestrator/graph.py`)

```python
class ScanState(TypedDict, total=False):
    scan_id: str
    repo: str
    ref: str
    mode: Literal["full", "pr"]
    repo_url: str
    commit: str
    pr: dict | None  # {number, head_sha, base_sha, check_run_id, files:[{path,patch}]}
    file_inventory: list[str]
    candidate_findings: Annotated[list[dict], add_unique]  # reducer for parallel scan groups, dedupes on fingerprint
    scan_meta: dict  # files_skipped, tool_errors, partial, usage totals
    validated_findings: list[dict]
    suppressed: list[dict]
    report_draft: dict
    report_status: Literal["approved", "defects"] | None
    report_defects: list[dict]
    report_links: dict | None
    retry_count: int
    decision: dict | None  # pr-gate decide_pr output
    override: dict | None  # {user, reason, timestamp}
    failure: dict | None  # {reason, detail}
    errors: list[str]
    started_at: float  # monotonic deadline = started_at + budget
```
Nodes: `prepare_repo, scan, validate_findings, build_report, validate_report, decide_pr, publish, human_review, fail`. Routing: `04` §9.

## 4. Cosmos DB (database `codeguardian`, partition key `/repository` = `"owner/name"`)

| Container | Doc | Fields |
|---|---|---|
| `findings` | one per fingerprint per repo | `id`=`"<fingerprint>"`, `repository`, `fingerprint`, `finding` (Finding JSON), `first_seen_scan`, `last_seen_scan`, `last_seen_at`, `state:"open\|fixed"`, `fixed_at` |
| `feedback` | one per fingerprint per repo | `id`=`"<fingerprint>"`, `repository`, `fingerprint`, `decision:"false_positive\|accepted_risk\|fixed"`, `note`, `decided_by`, `decided_at`, `rule_id`, `file_path` |
| `runs` | `type:"run"` | `id`=`scan_id`, `repository`, `mode`, `ref`, `commit`, `status`, `decision`, `overridden`, `override:{user,reason,timestamp}\|null`, `pr_number`, `check_run_id`, `counts`, `report_links`, `errors`, `usage`, `duration_ms`, `created_at`, `updated_at` |
| `runs` | `type:"checkpoint"` | `id`=`"ckpt:<scan_id>:<checkpoint_id>"`, `repository`, `scan_id`, `checkpoint` (serialised LangGraph checkpoint + metadata + pending writes) |
| `runs` | `type:"delivery"` | `id`=`"delivery:<X-GitHub-Delivery>"`, `repository`, `scan_id`, `received_at` (webhook dedupe) |

Suppression: a finding is suppressed when `feedback` has a doc with the same fingerprint and `decision ∈ {false_positive, accepted_risk}`. Also match a false-positive feedback by `rule_id` + `file_path` glob only if the doc sets it (stretch; not required).

## 5. Azure AI Search

**`security-kb`** (knowledge, RAG): `id` (key, string), `content` (searchable), `content_vector` (Collection(Single), dims per embedding model, HNSW), `source` (searchable+filterable, title/URL), `topic` (filterable), `language` (filterable), `cwe_id` (filterable), `owasp_id` (filterable), `mandatory` (Boolean, filterable). Chunk id = sha1 of `source + chunk index` so ingestion is idempotent.

**`findings-semantic`** (semantic memory): `id` (= fingerprint), `repository` (filterable), `content` (title + explanation + fix), `content_vector`, `cwe_id`, `status` (`confirmed|fixed|false_positive`), `updated_at`.

## 6. Blob Storage
Container `reports`; blobs `<scan_id>/report.html`, `<scan_id>/report.pdf`, `<scan_id>/report.json`. Only final (approved) reports are uploaded.

## 7. `/work` layout
`/work/<scan_id>/` = checked-out tree (no `.git`), plus `/work/<scan_id>/.cg_meta.json` = `{"repo_url","ref","commit","cloned_at"}` written by `repo-mcp`. Nothing else. Scan folders may be deleted by the orchestrator after publish (stretch).

## 8. Evaluation files
`evaluation/ground_truth.csv`: header `id,file,start_line,end_line,category,severity,cwe,description`. One row per seeded defect; matching rules `04` §11. `evaluation/seeded_repo/` is a deliberately vulnerable sample project we own. `evaluation/pr_cases/<n>/{case.json,diff.patch,files/…}` with `case.json = {"name","expected_decision","expected_blocking_cwe":[…]}`.
