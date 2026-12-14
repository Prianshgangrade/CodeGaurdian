---
source: Python Secure Coding Guide
kind: language_guide
topic: python secure coding
language: python
---
# Python Secure Coding Guide

## Validate input with schemas
Treat every value from HTTP requests, files, environment and message queues as untrusted. Validate with Pydantic models or explicit allow-lists: check type, length, range and format, and reject invalid data with a clear 4xx error. Convert early (`int(...)` in a try/except), never trust client-side validation, and never use input directly as a file name, SQL fragment, command argument or URL.

## Database access
Always use parameterised queries: `cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))` (psycopg, MySQL drivers) or `?` placeholders (sqlite3). With SQLAlchemy use bound parameters (`text("... WHERE id = :id")`, `.params(id=user_id)`) or the ORM expression language. Never build SQL with f-strings, `%` formatting, `.format()` or `+`. Allow-list dynamic identifiers such as ORDER BY columns. Use least-privilege database users and close connections with context managers.

## Running subprocesses
Avoid `os.system`, `os.popen` and `subprocess` with `shell=True`. Use `subprocess.run([program, arg1, arg2], check=True, capture_output=True, timeout=30)` with a fixed program and validated arguments. Never interpolate user input into a command string.

## Dynamic code and templates
Do not call `eval`, `exec`, `compile` or `__import__` on external data. Use `ast.literal_eval` for literal values. Do not render user-supplied Jinja templates (`render_template_string(user_input)`); keep autoescape enabled and treat `|safe` and `Markup` as dangerous.

## Deserialisation
Never load `pickle`, `marshal` or `shelve` data from an untrusted source: unpickling can execute arbitrary code. Parse YAML with `yaml.safe_load`, never `yaml.load` without `Loader=yaml.SafeLoader`. Prefer JSON and validate the result against a schema. Parse XML with `defusedxml`.

## Cryptography and randomness
Use the `cryptography` package for encryption (AES-GCM) and signing; do not invent algorithms. Do not use MD5 or SHA-1 for security; use SHA-256 or stronger for integrity and Argon2id or bcrypt for passwords. Generate tokens, keys and reset codes with `secrets` (`secrets.token_urlsafe(32)`), not `random`. Compare secrets with `hmac.compare_digest`.

## Secrets and configuration
No credentials in source code, notebooks, Docker images or git history. Read configuration from environment variables or Azure Key Vault via managed identity (`DefaultAzureCredential`). Keep `.env` out of version control and commit only `.env.example`. Never log secrets, tokens or personal data; mask values before logging.

## Files and paths
Never join user input to a path without resolving and checking the result stays inside the allowed base directory (`Path(base, name).resolve().is_relative_to(Path(base).resolve())`). Use `secure_filename` for uploaded names, create temporary files with `tempfile` (not predictable names in /tmp), and set restrictive permissions on files that hold secrets.

## Web frameworks
Never run Flask or Django in debug mode in production (`app.run(debug=True)` exposes the Werkzeug console and stack traces). Enable CSRF protection for cookie-based sessions, set `Secure`, `HttpOnly` and `SameSite` on cookies, return security headers (CSP, HSTS, X-Content-Type-Options), restrict CORS origins, and enforce authentication and authorisation in a central dependency or middleware, not per handler by memory.

## HTTP clients and SSRF
Keep TLS verification on: never pass `verify=False`. Set a `timeout` on every request. For user-influenced URLs, allow-list scheme and host and block private and link-local addresses to prevent SSRF. Limit redirects and response sizes.

## Error handling and resources
Catch specific exceptions, not bare `except:` or `except Exception: pass`; handle or re-raise, and log with context. Never return stack traces to clients. Use `with` for files, sockets, locks and database connections so resources are released on error. Check for `None` before attribute access, check list bounds and avoid off-by-one errors by iterating directly over collections.

## Dependencies
Pin exact versions in requirements files, use a lock file, remove unused packages, and scan with `pip-audit` in CI; upgrade vulnerable packages as soon as a fixed version exists. Install only from trusted indexes and verify hashes where possible.
