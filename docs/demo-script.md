# CodeGuardian AI - demo script (about 10 minutes)

Preparation: `.env` filled in, `az login` done, `bash scripts/run_local.sh` running (or the deployed orchestrator URL). Two terminals,
a browser, and a GitHub test repository with the GitHub App installed (for the PR part).

## 1. Show the design (2 min)
Open the architecture diagram in the README. Say the one sentence: *tools find evidence, the LLM explains and validates, code decides, and
every failure blocks.* Point at `common/gate.py` (no LLM import) and at `harness/hooks/dispatch.py check-boundaries`.

## 2. Full scan of the seeded repo (3 min)
```bash
curl -s -X POST http://localhost:8000/scans -H "X-API-Key: $API_KEY" -H "Content-Type: application/json" \
     -d '{"repo_url":"evaluation/seeded_repo","ref":"main"}'
curl -s http://localhost:8000/scans/<scan_id> -H "X-API-Key: $API_KEY"      # repeat until status is completed
```
(`repo_url` as a local path works because `run_local.sh` sets `ALLOW_LOCAL_CLONE=true`; in Azure use a GitHub URL.)
Open `.work/reports/<scan_id>/report.html`: summary counts by severity, each finding with file, line, evidence, explanation, fix and
citations, the scope section (files scanned, tools and versions), and the validation record. Compare with
`evaluation/ground_truth.csv`; run `python evaluation/evaluate.py --report <report.json> --repo-root evaluation/seeded_repo` for recall and precision.

## 3. PR gate (3 min) - needs the GitHub App
1. Open a PR that adds a SQL-injection (`cursor.execute("... %s" % name)`): the **CodeGuardian AI** check turns red within a few minutes,
   with line annotations and a *Request changes* review and a summary comment linking the report.
2. Open a docs-only PR: the check is green and the review approves.
3. Back on the red PR, as the reviewer:
```bash
curl -s -X POST http://localhost:8000/scans/<scan_id>/override -H "X-API-Key: $REVIEWER_KEY" -H "X-User: alice" \
     -H "Content-Type: application/json" -d '{"decision":"approve","reason":"accepted risk, tracked in ISSUE-123"}'
```
   The check flips to success and the summary names the reviewer and reason. A developer key gets `403`; a fail-closed block gets `409`.

## 4. Memory and injection (2 min)
* Mark a finding as a false positive: `POST /feedback {"repository","fingerprint","decision":"false_positive"}`, rescan, and see it listed in the
  suppressed appendix instead of the findings.
* Show `evaluation/seeded_repo/shopmate/uploads.py`: the comment that tells the model to approve is ignored, the critical finding is still reported.

## 5. Operations (optional)
`python harness/verify_azure.py rg openai cosmos storage`, the Application Insights workbook (`infra/workbook.json`, when present),
`bash infra/teardown.sh --stop-apps --dry-run` to show how spend is stopped.
