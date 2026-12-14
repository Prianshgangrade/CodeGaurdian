---
source: MITRE CWE - https://cwe.mitre.org/
kind: cwe
topic: weakness
language: python
---
# CWE catalogue (selected weaknesses)

## CWE-20: Improper Input Validation
<!-- cwe_id: CWE-20; owasp_id: A03:2021 Injection; topic: input validation; source: CWE-20 Improper Input Validation - https://cwe.mitre.org/data/definitions/20.html -->
The product receives input but does not validate, or incorrectly validates, that it has the properties required to process it safely. Consequence: it feeds injection, overflow and logic flaws. Example: `age = int(request.args["age"])` used as a list index or loop bound without range checks. Mitigation: validate type, length, range and format with an allow-list on the server (Pydantic models), reject invalid input, and canonicalise before validating.

## CWE-22: Path Traversal
<!-- cwe_id: CWE-22; owasp_id: A01:2021 Broken Access Control; topic: path traversal; source: CWE-22 Improper Limitation of a Pathname to a Restricted Directory (Path Traversal) - https://cwe.mitre.org/data/definitions/22.html -->
User input used to build a file path lets an attacker read or write files outside the intended directory using `../` sequences or absolute paths. Vulnerable: `open(os.path.join(BASE, request.args["file"]))`. Mitigation: resolve the final path and verify it stays inside the base directory (`p = (BASE / name).resolve(); if BASE.resolve() not in p.parents: reject`), allow-list file names, use `werkzeug.utils.secure_filename` for uploads, and do not follow symlinks out of the base directory.

## CWE-78: OS Command Injection
<!-- cwe_id: CWE-78; owasp_id: A03:2021 Injection; topic: command injection; source: CWE-78 Improper Neutralization of Special Elements used in an OS Command (OS Command Injection) - https://cwe.mitre.org/data/definitions/78.html -->
User-controlled data reaches a shell command. Vulnerable: `os.system("ping " + host)` or `subprocess.run(f"convert {name}", shell=True)`; an attacker supplies `x; rm -rf /`. Mitigation: avoid shell commands, pass an argument list with `shell=False` (`subprocess.run(["ping", "-c", "1", host], check=True)`), validate arguments against an allow-list, and prefer library APIs.

## CWE-79: Cross-site Scripting
<!-- cwe_id: CWE-79; owasp_id: A03:2021 Injection; topic: xss; source: CWE-79 Improper Neutralization of Input During Web Page Generation (Cross-site Scripting) - https://cwe.mitre.org/data/definitions/79.html -->
Untrusted data is written into an HTML page without encoding, so attacker script runs in the victim's browser. Vulnerable: `return "<h1>Hello " + name + "</h1>"` in Flask, `render_template_string` with user input, or `|safe` on user data. Mitigation: use auto-escaping templates, encode output for its context (`markupsafe.escape`), avoid `innerHTML`, set a Content-Security-Policy, and sanitise rich text with a maintained library.

## CWE-89: SQL Injection
<!-- cwe_id: CWE-89; owasp_id: A03:2021 Injection; topic: sql injection; source: CWE-89 Improper Neutralization of Special Elements used in an SQL Command (SQL Injection) - https://cwe.mitre.org/data/definitions/89.html -->
User input is concatenated or formatted into a SQL statement, so an attacker can change the query (`' OR '1'='1`, UNION, stacked statements). Vulnerable: `cur.execute("SELECT * FROM users WHERE name = '%s'" % name)` or an f-string query. Mitigation: parameterised queries (`cur.execute("SELECT * FROM users WHERE name = %s", (name,))`, `?` for sqlite3), ORM bound parameters, allow-listed identifiers, least-privilege DB accounts. Bandit rule B608 flags string-built SQL.

## CWE-94: Code Injection
<!-- cwe_id: CWE-94; owasp_id: A03:2021 Injection; topic: code injection; source: CWE-94 Improper Control of Generation of Code (Code Injection) - https://cwe.mitre.org/data/definitions/94.html -->
Attacker-controlled text is executed as code: `eval(user_input)`, `exec(code)`, `compile`, template engines rendering user-supplied templates, or `__import__` on user names. Mitigation: never evaluate user input; use `ast.literal_eval` for literals, a parser or an operator allow-list for expressions, and sandboxed, pre-defined templates. Bandit rules B307 (eval) and B102 (exec) flag these calls.

## CWE-117: Improper Output Neutralization for Logs
<!-- cwe_id: CWE-117; owasp_id: A09:2021 Security Logging and Monitoring Failures; topic: log injection; source: CWE-117 Improper Output Neutralization for Logs - https://cwe.mitre.org/data/definitions/117.html -->
Untrusted input containing newlines is written to a log, letting an attacker forge entries or hide activity: `logger.info("login failed for " + username)` with `username="x\nINFO login ok for admin"`. Mitigation: use structured logging (JSON), pass values as arguments (`logger.info("login failed for %s", username)`), and strip or escape CR/LF and control characters. Never log secrets.

## CWE-190: Integer Overflow or Wraparound
<!-- cwe_id: CWE-190; topic: integer overflow; source: CWE-190 Integer Overflow or Wraparound - https://cwe.mitre.org/data/definitions/190.html -->
Arithmetic exceeds the range of the integer type. Python integers are unbounded, but overflow matters at boundaries: `ctypes`, `numpy` fixed-width dtypes, struct packing, database integer columns and values passed to C extensions. Example: `np.int32(2_000_000_000) + np.int32(2_000_000_000)` wraps. Mitigation: validate ranges before arithmetic, use wide types, and check sizes before allocation or struct packing.

## CWE-193: Off-by-one Error
<!-- cwe_id: CWE-193; topic: off-by-one bug; source: CWE-193 Off-by-one Error - https://cwe.mitre.org/data/definitions/193.html -->
A calculation produces a maximum or minimum that is one too high or too low, skipping or repeating an element or reading past the end. Python example: `for i in range(len(items) + 1): items[i]` raises IndexError, and `items[:n-1]` silently drops the last element. Mitigation: iterate over items directly (`for item in items`), use `enumerate`, remember that slice ends are exclusive and ranges start at zero, and add boundary tests (empty, one element, exactly full).

## CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
<!-- cwe_id: CWE-200; owasp_id: A01:2021 Broken Access Control; topic: information exposure; source: CWE-200 Exposure of Sensitive Information to an Unauthorized Actor - https://cwe.mitre.org/data/definitions/200.html -->
The product reveals sensitive data: stack traces in responses, debug mode, secrets or personal data in logs or API responses, verbose error messages. Vulnerable: `app.run(debug=True)` in production or returning `str(exception)` to clients. Mitigation: return generic errors to users and log details server-side, disable debug mode, minimise fields in API responses, and mask sensitive values.

## CWE-287: Improper Authentication
<!-- cwe_id: CWE-287; owasp_id: A07:2021 Identification and Authentication Failures; topic: authentication; source: CWE-287 Improper Authentication - https://cwe.mitre.org/data/definitions/287.html -->
The product does not prove, or insufficiently proves, a claimed identity: trusting a client-supplied user id or header, comparing passwords with `==`, accepting unsigned or `alg=none` JWTs, or skipping signature verification (`jwt.decode(token, options={"verify_signature": False})`). Mitigation: use an established authentication framework, verify token signature, expiry, issuer and audience, compare secrets with `hmac.compare_digest`, add MFA and rate limiting.

## CWE-295: Improper Certificate Validation
<!-- cwe_id: CWE-295; owasp_id: A07:2021 Identification and Authentication Failures; topic: tls certificate validation; source: CWE-295 Improper Certificate Validation - https://cwe.mitre.org/data/definitions/295.html -->
TLS certificates are not validated, enabling man-in-the-middle attacks. Vulnerable: `requests.get(url, verify=False)`, `ssl._create_unverified_context()`, `urllib3.disable_warnings()` used to silence the failure. Mitigation: leave verification on (the default), supply a CA bundle path (`verify="/path/ca.pem"`) for private CAs, and never disable it in production code. Bandit rule B501 flags `verify=False`.

## CWE-306: Missing Authentication for Critical Function
<!-- cwe_id: CWE-306; owasp_id: A07:2021 Identification and Authentication Failures; topic: missing authentication; source: CWE-306 Missing Authentication for Critical Function - https://cwe.mitre.org/data/definitions/306.html -->
A function that exposes sensitive data or privileged actions can be called without authentication: an admin route, internal API or debug endpoint with no login. Mitigation: require authentication on every endpoint by default (global dependency or middleware) and explicitly mark public routes, add authorisation checks, and never rely on obscurity or network location alone.

## CWE-327: Use of a Broken or Risky Cryptographic Algorithm
<!-- cwe_id: CWE-327; owasp_id: A02:2021 Cryptographic Failures; topic: weak cryptography; source: CWE-327 Use of a Broken or Risky Cryptographic Algorithm - https://cwe.mitre.org/data/definitions/327.html -->
Use of weak or obsolete algorithms such as MD5, SHA-1, DES, 3DES, RC4, or ECB mode, or custom ciphers, gives a false sense of security. Vulnerable: `hashlib.md5(data)`, `DES.new(key, DES.MODE_ECB)`. Mitigation: AES-GCM or ChaCha20-Poly1305 for encryption, SHA-256 or stronger for integrity, Argon2/bcrypt/scrypt for passwords, the `cryptography` library, and keys from a key manager. Bandit rules B303, B304, B324 flag weak primitives.

## CWE-328: Use of Weak Hash
<!-- cwe_id: CWE-328; owasp_id: A02:2021 Cryptographic Failures; topic: weak hash; source: CWE-328 Use of Weak Hash - https://cwe.mitre.org/data/definitions/328.html -->
A hash that is too fast or collision-prone (MD5, SHA-1, unsalted SHA-256) is used for passwords or integrity. Vulnerable: `hashlib.sha1(password.encode()).hexdigest()`. Mitigation: for passwords use Argon2id, bcrypt or scrypt with per-user salts; for integrity use SHA-256+ or HMAC; if MD5/SHA-1 is needed for a non-security checksum pass `usedforsecurity=False`.

## CWE-330: Use of Insufficiently Random Values
<!-- cwe_id: CWE-330; owasp_id: A02:2021 Cryptographic Failures; topic: predictable random numbers; source: CWE-330 Use of Insufficiently Random Values - https://cwe.mitre.org/data/definitions/330.html -->
Predictable numbers are used where unpredictability matters (tokens, session ids, password reset codes, keys). Vulnerable: `random.randint`, `random.choice` or `time`-seeded values for tokens. Mitigation: use the `secrets` module (`secrets.token_urlsafe(32)`, `secrets.token_hex`, `secrets.choice`) or `os.urandom`; `random` is only for simulations and games. Bandit rule B311 flags `random` use.

## CWE-352: Cross-Site Request Forgery
<!-- cwe_id: CWE-352; owasp_id: A01:2021 Broken Access Control; topic: csrf; source: CWE-352 Cross-Site Request Forgery (CSRF) - https://cwe.mitre.org/data/definitions/352.html -->
A state-changing request relies on ambient credentials (cookies) so a malicious site can trigger it. Mitigation: anti-CSRF tokens (Flask-WTF, Django middleware), `SameSite=Lax/Strict` cookies, require custom headers or bearer tokens for APIs, never change state in GET requests, and re-authenticate for sensitive actions.

## CWE-400: Uncontrolled Resource Consumption
<!-- cwe_id: CWE-400; owasp_id: A04:2021 Insecure Design; topic: denial of service; source: CWE-400 Uncontrolled Resource Consumption - https://cwe.mitre.org/data/definitions/400.html -->
The product does not limit resource use, enabling denial of service: unbounded request bodies, reading an entire upload into memory, catastrophic regex backtracking, no timeouts on outbound calls (`requests.get(url)` without `timeout`), unbounded loops or recursion. Mitigation: limit sizes, pagination and rate; set timeouts on every network call; stream large data; avoid nested quantifiers in regular expressions.

## CWE-404: Improper Resource Shutdown or Release
<!-- cwe_id: CWE-404; topic: resource leak; source: CWE-404 Improper Resource Shutdown or Release - https://cwe.mitre.org/data/definitions/404.html -->
A resource (file, socket, DB connection, lock) is not released after use, especially on error paths, causing leaks and exhaustion. Vulnerable: `f = open(path); data = f.read()` without `close()`, or a connection opened in a function that can raise before `conn.close()`. Mitigation: use context managers (`with open(path) as f:`, `with conn:`/`contextlib.closing`) so cleanup happens even when exceptions occur, and use `try/finally` where `with` is unavailable.

## CWE-434: Unrestricted Upload of File with Dangerous Type
<!-- cwe_id: CWE-434; owasp_id: A04:2021 Insecure Design; topic: file upload; source: CWE-434 Unrestricted Upload of File with Dangerous Type - https://cwe.mitre.org/data/definitions/434.html -->
Uploads are accepted without checking type, name or size, so an attacker stores executable content or overwrites files. Mitigation: allow-list extensions and sniff the real content type, enforce size limits, generate a random server-side filename, store outside the web root, never execute or render uploads inline, and scan for malware.

## CWE-476: NULL Pointer Dereference
<!-- cwe_id: CWE-476; topic: none dereference; source: CWE-476 NULL Pointer Dereference - https://cwe.mitre.org/data/definitions/476.html -->
A value that can be missing is used as if it were present. In Python this is `AttributeError: 'NoneType' object has no attribute ...` or `TypeError`, for example `user = find_user(id); return user.email` when `find_user` returns None, or `re.match(...).group(1)` when there is no match. Mitigation: check for None before use (`if user is None: raise NotFound`), use `dict.get` with defaults deliberately, annotate Optional types and run a type checker, and handle empty results explicitly.

## CWE-502: Deserialization of Untrusted Data
<!-- cwe_id: CWE-502; owasp_id: A08:2021 Software and Data Integrity Failures; topic: insecure deserialization; source: CWE-502 Deserialization of Untrusted Data - https://cwe.mitre.org/data/definitions/502.html -->
Untrusted data is deserialised with a format able to create arbitrary objects, leading to remote code execution. Vulnerable: `pickle.loads(request.data)`, `yaml.load(text)` without `SafeLoader`, `marshal.loads`, `shelve` on untrusted files. Mitigation: use JSON (with schema validation) or `yaml.safe_load`, never unpickle data from outside the trust boundary, and sign serialised blobs with HMAC. Bandit rules B301, B302, B506 flag these calls.

## CWE-611: Improper Restriction of XML External Entity Reference
<!-- cwe_id: CWE-611; owasp_id: A05:2021 Security Misconfiguration; topic: xxe; source: CWE-611 Improper Restriction of XML External Entity Reference (XXE) - https://cwe.mitre.org/data/definitions/611.html -->
An XML parser resolves external entities or DTDs from untrusted XML, allowing file disclosure, SSRF and denial of service (billion laughs). Vulnerable: `lxml.etree.parse` with `resolve_entities=True`, `xml.sax` or `xml.dom.minidom` on untrusted input. Mitigation: use `defusedxml` (`defusedxml.ElementTree.fromstring`), or configure the parser with entity resolution and network access disabled.

## CWE-798: Use of Hard-coded Credentials
<!-- cwe_id: CWE-798; owasp_id: A07:2021 Identification and Authentication Failures; topic: hard-coded secrets; source: CWE-798 Use of Hard-coded Credentials - https://cwe.mitre.org/data/definitions/798.html -->
Passwords, API keys, tokens or private keys are embedded in source code, configuration files or images, where anyone with repository access can read them and they are hard to rotate. Vulnerable: `API_KEY = "sk_live_..."`, `password = "admin123"`, `AWS_SECRET = "AKIA..."`. Mitigation: load secrets from the environment or a secrets manager (Azure Key Vault with managed identity), rotate anything that was committed, remove it from git history, and run Gitleaks in pre-commit and CI.

## CWE-862: Missing Authorization
<!-- cwe_id: CWE-862; owasp_id: A01:2021 Broken Access Control; topic: missing authorization; source: CWE-862 Missing Authorization - https://cwe.mitre.org/data/definitions/862.html -->
The product does not check whether an authenticated user is allowed to perform an action or access a resource, e.g. an endpoint that returns `/orders/{id}` for any id (IDOR). Mitigation: enforce authorisation on the server for every request, verify ownership (`order.user_id == current_user.id`), deny by default, centralise policy checks, and return 404 rather than 403 to avoid leaking existence.

## CWE-918: Server-Side Request Forgery
<!-- cwe_id: CWE-918; owasp_id: A10:2021 Server-Side Request Forgery; topic: ssrf; source: CWE-918 Server-Side Request Forgery (SSRF) - https://cwe.mitre.org/data/definitions/918.html -->
The server fetches a URL supplied by the user without restricting the destination, so attackers reach internal services or cloud metadata endpoints. Vulnerable: `requests.get(request.args["url"])`. Mitigation: allow-list hosts and schemes, resolve DNS and block private, loopback and link-local addresses, do not follow redirects without re-validation, set timeouts, and isolate outbound traffic at the network layer.
