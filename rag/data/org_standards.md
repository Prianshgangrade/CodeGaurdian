---
source: Organisation Coding Standards
kind: org_standard
topic: organisation standard
language: general
mandatory: false
---
# Organisation Coding Standards

## ORG-SEC-001: Use parameterised queries
<!-- source: Organisation Coding Standards ORG-SEC-001 Parameterised queries; mandatory: true; cwe_id: CWE-89; topic: sql -->
MANDATORY. All database access must use parameterised queries or ORM bound parameters. Building SQL with string concatenation, f-strings, `%` formatting or `.format()` is forbidden. Dynamic identifiers must come from an allow-list. Violations are blocking in code review and in the PR gate.

## ORG-SEC-002: No hard-coded secrets
<!-- source: Organisation Coding Standards ORG-SEC-002 No hard-coded secrets; mandatory: true; cwe_id: CWE-798; topic: secrets -->
MANDATORY. Passwords, API keys, tokens, connection strings and private keys must never appear in source code, tests, configuration committed to git, or container images. Use environment variables locally and Azure Key Vault with managed identity in Azure. Commit only `.env.example`. A leaked secret must be rotated immediately.

## ORG-SEC-003: No eval or exec on external data
<!-- source: Organisation Coding Standards ORG-SEC-003 No eval or exec; mandatory: true; cwe_id: CWE-94; topic: code execution -->
MANDATORY. `eval`, `exec`, `compile`, `os.system` and `subprocess` with `shell=True` are forbidden on data that originates outside the process. Use `ast.literal_eval`, argument lists and allow-lists instead.

## ORG-SEC-004: Validate all external input
<!-- source: Organisation Coding Standards ORG-SEC-004 Input validation; mandatory: true; cwe_id: CWE-20; topic: input validation -->
MANDATORY. Every external input (HTTP, files, queues, environment) is validated on the server against a schema or allow-list before use. Invalid input is rejected with a 4xx response; it is never silently corrected.

## ORG-SEC-005: Approved cryptography only
<!-- source: Organisation Coding Standards ORG-SEC-005 Approved cryptography; mandatory: true; cwe_id: CWE-327; topic: cryptography -->
MANDATORY. Use AES-GCM, SHA-256 or stronger, RSA-2048 or stronger, and Argon2id or bcrypt for passwords. MD5, SHA-1, DES, 3DES and RC4 are not allowed for security purposes. Tokens and keys are generated with `secrets` or `os.urandom`, never `random`.

## ORG-SEC-006: Safe deserialisation
<!-- source: Organisation Coding Standards ORG-SEC-006 Safe deserialisation; mandatory: true; cwe_id: CWE-502; topic: deserialization -->
MANDATORY. Never use `pickle`, `marshal` or `yaml.load` on untrusted data. Use JSON with schema validation or `yaml.safe_load`.

## ORG-ERR-001: Error handling
<!-- source: Organisation Coding Standards ORG-ERR-001 Error handling; mandatory: true; topic: error handling -->
MANDATORY. Catch specific exceptions; bare `except:` and `except Exception: pass` are forbidden. Errors are logged with context and either handled or re-raised. API errors use the documented error shape and never expose stack traces or internal details to clients.

## ORG-LOG-001: Logging without secrets
<!-- source: Organisation Coding Standards ORG-LOG-001 Logging without secrets; mandatory: true; cwe_id: CWE-200; topic: logging -->
MANDATORY. Logs must not contain passwords, tokens, keys, session ids or personal data. Mask values (first four characters plus `***`) before logging. Use structured JSON logs that include a request id and, for scans, the scan id. Do not log raw request bodies.

## ORG-DEP-001: Dependency pinning and scanning
<!-- source: Organisation Coding Standards ORG-DEP-001 Dependency pinning and scanning; mandatory: true; topic: dependencies -->
MANDATORY. Dependencies are pinned to exact versions and scanned with pip-audit (Python) or npm audit (JavaScript) in CI. Vulnerable dependencies with a published fix must be upgraded before merge.

## ORG-RES-001: Release resources
<!-- source: Organisation Coding Standards ORG-RES-001 Release resources; mandatory: false; cwe_id: CWE-404; topic: resource handling -->
Files, sockets, locks and database connections are opened with context managers (`with`) so they are released on every path. Network calls set an explicit timeout.

## ORG-STYLE-001: Naming conventions
<!-- source: Organisation Coding Standards ORG-STYLE-001 Naming conventions; mandatory: false; topic: style -->
Python names follow PEP 8: `snake_case` for functions and variables, `PascalCase` for classes, `UPPER_SNAKE_CASE` for constants. Names describe intent; single-letter names are limited to loop indices. JSON keys are `snake_case`.

## ORG-STYLE-002: Function size and complexity
<!-- source: Organisation Coding Standards ORG-STYLE-002 Function size and complexity; mandatory: false; topic: maintainability -->
Functions should do one thing, stay under about 50 lines and keep cyclomatic complexity below 10. Split long functions, remove duplicated code and delete dead code and unused imports instead of commenting them out.
