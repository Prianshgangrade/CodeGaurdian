---
source: Remediation Patterns (before and after)
kind: remediation
topic: remediation pattern
language: python
---
# Remediation patterns

## Fix CWE-89 SQL injection: parameterise the query
<!-- cwe_id: CWE-89; owasp_id: A03:2021 Injection; source: Remediation Pattern - CWE-89 SQL injection (parameterised query); topic: sql injection fix -->
Before: `query = "SELECT * FROM users WHERE name = '%s'" % name; cursor.execute(query)`
After: `cursor.execute("SELECT * FROM users WHERE name = %s", (name,))` (use `?` and a tuple with sqlite3). For dynamic column names, map user input through an allow-list dictionary instead of formatting it into the SQL.

## Fix CWE-78 command injection: argument list, no shell
<!-- cwe_id: CWE-78; owasp_id: A03:2021 Injection; source: Remediation Pattern - CWE-78 command injection (argument list); topic: command injection fix -->
Before: `os.system("ping -c 1 " + host)`
After: `subprocess.run(["ping", "-c", "1", host], check=True, capture_output=True, timeout=10)` after validating `host` against an allow-list or `ipaddress.ip_address(host)`.

## Fix CWE-502 insecure deserialisation: JSON or safe_load
<!-- cwe_id: CWE-502; owasp_id: A08:2021 Software and Data Integrity Failures; source: Remediation Pattern - CWE-502 deserialization (json, safe_load); topic: deserialization fix -->
Before: `obj = pickle.loads(request.data)` or `config = yaml.load(text)`
After: `obj = json.loads(request.data)` validated with a Pydantic model, and `config = yaml.safe_load(text)`.

## Fix CWE-798 hard-coded credentials: environment or Key Vault
<!-- cwe_id: CWE-798; owasp_id: A07:2021 Identification and Authentication Failures; source: Remediation Pattern - CWE-798 hard-coded credentials (environment, Key Vault); topic: secrets fix -->
Before: `API_KEY = "<hard-coded live key>"`
After: `API_KEY = os.environ["API_KEY"]` locally, or in Azure `SecretClient(vault_url, DefaultAzureCredential()).get_secret("api-key").value`. Rotate the exposed key and purge it from git history.

## Fix CWE-327 weak hash for passwords: use a password hash
<!-- cwe_id: CWE-327; owasp_id: A02:2021 Cryptographic Failures; source: Remediation Pattern - CWE-327 weak hash and password storage (bcrypt, argon2); topic: weak hash fix -->
Before: `digest = hashlib.md5(password.encode()).hexdigest()`
After: `hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())` and verify with `bcrypt.checkpw(password.encode(), hashed)`; or `argon2.PasswordHasher().hash(password)`. For non-security checksums use `hashlib.sha256` or `hashlib.md5(data, usedforsecurity=False)`.

## Fix CWE-22 path traversal: resolve and check the base directory
<!-- cwe_id: CWE-22; owasp_id: A01:2021 Broken Access Control; source: Remediation Pattern - CWE-22 path traversal (resolve and check base); topic: path traversal fix -->
Before: `open(os.path.join(UPLOAD_DIR, filename)).read()`
After: `base = Path(UPLOAD_DIR).resolve(); p = (base / filename).resolve(); if not p.is_relative_to(base): abort(400); p.read_text()`.

## Fix CWE-295 disabled TLS verification: keep verification on
<!-- cwe_id: CWE-295; owasp_id: A07:2021 Identification and Authentication Failures; source: Remediation Pattern - CWE-295 certificate validation (verify=True); topic: tls fix -->
Before: `requests.get(url, verify=False)`
After: `requests.get(url, timeout=10)` (verification is on by default) or `requests.get(url, verify="/etc/ssl/corp-ca.pem", timeout=10)` for a private CA.

## Fix CWE-330 predictable tokens: use secrets
<!-- cwe_id: CWE-330; owasp_id: A02:2021 Cryptographic Failures; source: Remediation Pattern - CWE-330 insufficiently random values (secrets module); topic: random fix -->
Before: `token = str(random.randint(100000, 999999))`
After: `token = secrets.token_urlsafe(32)` (or `f"{secrets.randbelow(10**6):06d}"` for a numeric code) and compare with `hmac.compare_digest`.

## Fix CWE-79 cross-site scripting: escape output
<!-- cwe_id: CWE-79; owasp_id: A03:2021 Injection; source: Remediation Pattern - CWE-79 cross-site scripting (escape output); topic: xss fix -->
Before: `return "<h1>Hello " + name + "</h1>"`
After: `return render_template("hello.html", name=name)` with autoescape on, or `return f"<h1>Hello {escape(name)}</h1>"` using `markupsafe.escape`.

## Fix CWE-94 eval of user input: literal_eval or a parser
<!-- cwe_id: CWE-94; owasp_id: A03:2021 Injection; source: Remediation Pattern - CWE-94 code injection (ast.literal_eval); topic: eval fix -->
Before: `result = eval(request.args["expr"])`
After: `value = ast.literal_eval(text)` for literals, or map an allow-listed operation name to a function: `OPS = {"add": operator.add}; OPS[name](a, b)`.

## Fix CWE-918 SSRF: allow-list the destination
<!-- cwe_id: CWE-918; owasp_id: A10:2021 Server-Side Request Forgery; source: Remediation Pattern - CWE-918 server-side request forgery (allow-list); topic: ssrf fix -->
Before: `requests.get(request.args["url"])`
After: `u = urlparse(url); if u.scheme != "https" or u.hostname not in ALLOWED_HOSTS: abort(400)`, then resolve the host and reject private addresses (`ipaddress.ip_address(ip).is_private`), and call `requests.get(url, timeout=5, allow_redirects=False)`.

## Fix CWE-476 missing None check: guard before use
<!-- cwe_id: CWE-476; source: Remediation Pattern - CWE-476 None dereference (guard clause); topic: null handling fix -->
Before: `user = find_user(uid); return user.email`
After: `user = find_user(uid); if user is None: raise NotFoundError(uid); return user.email`. For regex: `m = pattern.match(s); if m is None: return None; return m.group(1)`.

## Fix CWE-404 resource leak: use a context manager
<!-- cwe_id: CWE-404; source: Remediation Pattern - CWE-404 resource leak (with statement); topic: resource leak fix -->
Before: `f = open(path); data = f.read()` (never closed if read raises)
After: `with open(path, encoding="utf-8") as f: data = f.read()`. For database connections: `with contextlib.closing(sqlite3.connect(db)) as conn:`.

## Fix CWE-193 off-by-one: iterate directly
<!-- cwe_id: CWE-193; source: Remediation Pattern - CWE-193 off-by-one error (iterate directly); topic: off-by-one fix -->
Before: `for i in range(len(items) + 1): total += items[i]` (IndexError) or `items[:len(items) - 1]` (drops the last item)
After: `for item in items: total += item` or `sum(items)`; slice with `items[:n]` and test the empty, single-element and full cases.

## Fix CWE-611 XXE: use defusedxml
<!-- cwe_id: CWE-611; owasp_id: A05:2021 Security Misconfiguration; source: Remediation Pattern - CWE-611 XML external entities (defusedxml); topic: xxe fix -->
Before: `tree = xml.etree.ElementTree.fromstring(untrusted_xml)` or `lxml.etree.parse(f)` with entities enabled
After: `from defusedxml.ElementTree import fromstring; tree = fromstring(untrusted_xml)`.
