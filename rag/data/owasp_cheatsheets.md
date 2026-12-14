---
source: OWASP Cheat Sheet Series - https://cheatsheetseries.owasp.org/
kind: owasp
topic: defensive coding
language: python
---
# OWASP Cheat Sheets (Python focus)

## SQL Injection Prevention
<!-- source: OWASP Cheat Sheet - SQL Injection Prevention - https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html; owasp_id: A03:2021 Injection; cwe_id: CWE-89; topic: sql injection -->
Build SQL queries safely with parameterised queries (prepared statements): the SQL text contains placeholders and the driver sends values separately, so input can never change the query structure. In Python use `cursor.execute("SELECT * FROM users WHERE name = %s", (name,))` (or `?` with sqlite3), or an ORM such as SQLAlchemy with bound parameters. Never use string concatenation, f-strings, `%` formatting or `.format()` to put user data into SQL. Identifiers (table or column names) cannot be parameterised: map them from an allow-list. Also use least-privilege database accounts and validate input as defence in depth.

## OS Command Injection Defense
<!-- source: OWASP Cheat Sheet - OS Command Injection Defense - https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html; owasp_id: A03:2021 Injection; cwe_id: CWE-78; topic: command injection -->
Avoid calling OS commands. If unavoidable, use `subprocess.run([...], shell=False)` with a list of arguments so no shell parses user input, validate arguments against an allow-list, and never pass user data to `os.system`, `os.popen` or `subprocess` with `shell=True`. Use `shlex.quote` only as a last resort. Prefer library APIs (for example `shutil`, `zipfile`) over shelling out.

## Input Validation
<!-- source: OWASP Cheat Sheet - Input Validation - https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html; owasp_id: A03:2021 Injection; cwe_id: CWE-20; topic: input validation -->
Validate all input on the server, as early as possible, against an allow-list (type, length, range, format). Prefer strict schemas (Pydantic models) to ad-hoc checks, reject rather than silently fix invalid input, and canonicalise before validating. Validation complements, but does not replace, context-specific output encoding and parameterised APIs.

## Password Storage
<!-- source: OWASP Cheat Sheet - Password Storage - https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html; owasp_id: A02:2021 Cryptographic Failures; cwe_id: CWE-328; topic: password hashing -->
Never store passwords in clear text or with fast general-purpose hashes (MD5, SHA-1, plain SHA-256). Hash passwords with a memory-hard or adaptive algorithm: Argon2id first choice, otherwise scrypt, bcrypt or PBKDF2 with a high iteration count; each password gets a unique random salt (built in to these libraries). In Python use `argon2-cffi` or `bcrypt`. Compare with the library's verify function (constant time) and rehash when parameters are upgraded.

## Cryptographic Storage
<!-- source: OWASP Cheat Sheet - Cryptographic Storage - https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html; owasp_id: A02:2021 Cryptographic Failures; cwe_id: CWE-327; topic: encryption -->
Use well-reviewed libraries and strong algorithms: AES-256-GCM (authenticated encryption), RSA-2048+ or ECDSA/Ed25519, SHA-256 or stronger. Avoid DES, 3DES, RC4, ECB mode, MD5 and SHA-1. Generate keys with a CSPRNG, store them in a key management service (Azure Key Vault), rotate them, and never hard-code them. In Python use the `cryptography` package, not hand-written primitives.

## Deserialization Cheat Sheet
<!-- source: OWASP Cheat Sheet - Deserialization - https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html; owasp_id: A08:2021 Software and Data Integrity Failures; cwe_id: CWE-502; topic: deserialization -->
Do not deserialise untrusted data with formats that can instantiate arbitrary objects. In Python `pickle.loads`, `marshal`, and `yaml.load` with the default or full loader can execute code embedded in the payload. Use JSON with schema validation, `yaml.safe_load`, and sign or authenticate serialised data (HMAC) if it must round-trip through the client.

## Server-Side Request Forgery Prevention
<!-- source: OWASP Cheat Sheet - Server-Side Request Forgery Prevention - https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html; owasp_id: A10:2021 Server-Side Request Forgery; cwe_id: CWE-918; topic: ssrf -->
Allow-list the destinations your application may call. Parse the URL, require https, check the host against the allow-list, resolve DNS and reject private, loopback and link-local ranges (including 169.254.169.254), disable automatic redirects or re-validate each hop, set timeouts, and run outbound calls from a network segment without access to internal services.

## Cross Site Scripting Prevention
<!-- source: OWASP Cheat Sheet - Cross Site Scripting Prevention - https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html; owasp_id: A03:2021 Injection; cwe_id: CWE-79; topic: xss -->
Encode output for the context it lands in (HTML body, attribute, JavaScript, URL). Use frameworks that auto-escape (Jinja2 autoescape, Django templates, React) and avoid bypasses such as `|safe`, `Markup`, `innerHTML` and `dangerouslySetInnerHTML` with untrusted data. Add a Content-Security-Policy as defence in depth and sanitise rich HTML with a maintained library such as bleach or DOMPurify.

## Secrets Management
<!-- source: OWASP Cheat Sheet - Secrets Management - https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html; owasp_id: A07:2021 Identification and Authentication Failures; cwe_id: CWE-798; topic: secrets -->
Never commit passwords, API keys, tokens or private keys. Keep them in a secrets manager (Azure Key Vault) and load them at runtime through managed identity; use short-lived credentials, rotate on a schedule and after any exposure, scan repositories and history with a secret scanner (Gitleaks) in CI and pre-commit, and keep secrets out of logs, images and error messages.

## File Upload
<!-- source: OWASP Cheat Sheet - File Upload - https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html; owasp_id: A04:2021 Insecure Design; cwe_id: CWE-434; topic: file upload -->
Allow-list extensions and verify the content type by inspecting the file, enforce a size limit, store uploads outside the web root with a generated name (never the user-supplied name), never execute uploaded files, and scan for malware. Do not trust the client-supplied Content-Type header.

## Logging
<!-- source: OWASP Cheat Sheet - Logging - https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html; owasp_id: A09:2021 Security Logging and Monitoring Failures; cwe_id: CWE-117; topic: logging -->
Log security events (authentication, authorisation failures, validation failures, admin actions) with timestamp, user, source and outcome. Never log passwords, tokens, session ids, full card numbers or other sensitive data. Neutralise CR/LF and other control characters from untrusted values before logging, or use structured (JSON) logging so injected newlines cannot forge entries.
