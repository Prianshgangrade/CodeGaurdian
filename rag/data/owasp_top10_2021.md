---
source: OWASP Top 10:2021 - https://owasp.org/Top10/
kind: owasp
topic: web application security risks
language: general
---
# OWASP Top 10:2021

## A01:2021 Broken Access Control
<!-- owasp_id: A01:2021 Broken Access Control; topic: access control; source: OWASP Top 10:2021 A01 Broken Access Control - https://owasp.org/Top10/A01_2021-Broken_Access_Control/ -->
Access control enforces that users cannot act outside their intended permissions. Failures lead to unauthorised disclosure, modification or destruction of data. Typical causes: missing authorisation checks on endpoints, insecure direct object references (changing an id in the URL to read another user's record), path traversal, CORS misconfiguration, and CSRF. Prevention: deny by default, enforce access control on the server for every request, check object ownership, log access control failures, rate limit APIs, and invalidate sessions and tokens on logout. Related weaknesses: CWE-22, CWE-200, CWE-352, CWE-862.

## A02:2021 Cryptographic Failures
<!-- owasp_id: A02:2021 Cryptographic Failures; topic: cryptography; source: OWASP Top 10:2021 A02 Cryptographic Failures - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/ -->
Failures related to cryptography often expose sensitive data: clear-text transmission, weak or deprecated algorithms (MD5, SHA-1, DES, ECB mode), hard-coded or weak keys, missing certificate validation, and predictable random numbers. Prevention: classify data, do not store sensitive data you do not need, encrypt data in transit (TLS) and at rest, use strong standard algorithms (AES-GCM, SHA-256 and above), hash passwords with an adaptive function (Argon2, bcrypt, scrypt), generate keys and tokens with a cryptographically secure random generator, never roll your own crypto. Related weaknesses: CWE-327, CWE-328, CWE-330.

## A03:2021 Injection
<!-- owasp_id: A03:2021 Injection; topic: injection; source: OWASP Top 10:2021 A03 Injection - https://owasp.org/Top10/A03_2021-Injection/ -->
An application is vulnerable to injection when user-supplied data is not validated, filtered or sanitised and is concatenated into an interpreter: SQL, OS commands, LDAP, expression languages, templates or HTML (cross-site scripting). Prevention: use a safe API that separates code from data (parameterised queries, argument lists instead of shell strings), validate input on the server with allow-lists, escape output for its context, and never build queries or commands with string concatenation or formatting. Related weaknesses: CWE-20, CWE-78, CWE-79, CWE-89, CWE-94.

## A04:2021 Insecure Design
<!-- owasp_id: A04:2021 Insecure Design; topic: secure design; source: OWASP Top 10:2021 A04 Insecure Design - https://owasp.org/Top10/A04_2021-Insecure_Design/ -->
Insecure design is a missing or ineffective control that no perfect implementation can fix. Prevention: use threat modelling and secure design patterns, establish a secure development lifecycle, write unit and integration tests for abuse cases, limit resource consumption per user and tenant, and segregate tiers. Examples: unrestricted file upload (CWE-434), no limits on resource use (CWE-400), business-logic flaws such as skipping a payment step.

## A05:2021 Security Misconfiguration
<!-- owasp_id: A05:2021 Security Misconfiguration; topic: configuration; source: OWASP Top 10:2021 A05 Security Misconfiguration - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/ -->
Missing hardening, unnecessary features enabled, default accounts and passwords, verbose error messages with stack traces, debug mode in production (for example Flask debug=True), and XML parsers that resolve external entities (XXE, CWE-611). Prevention: a repeatable hardening process, a minimal platform without unused features, review of cloud permissions, security headers, and automated verification of configuration in every environment.

## A06:2021 Vulnerable and Outdated Components
<!-- owasp_id: A06:2021 Vulnerable and Outdated Components; topic: dependencies; source: OWASP Top 10:2021 A06 Vulnerable and Outdated Components - https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/ -->
You are vulnerable if you do not know the versions of every component you use, if software is unsupported or out of date, or if you do not scan for vulnerabilities regularly. Prevention: maintain an inventory (SBOM), remove unused dependencies, pin versions, continuously monitor advisories (pip-audit, npm audit, OSV, GitHub advisories), and upgrade to a fixed version as soon as one exists. Only obtain components from official sources over secure links.

## A07:2021 Identification and Authentication Failures
<!-- owasp_id: A07:2021 Identification and Authentication Failures; topic: authentication; source: OWASP Top 10:2021 A07 Identification and Authentication Failures - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/ -->
Weaknesses in confirming identity and managing sessions: credential stuffing, brute force, default or weak passwords, hard-coded credentials, missing multi-factor authentication, exposed session identifiers, and sessions that are not invalidated. Prevention: multi-factor authentication, no default credentials, password policy checks, rate limiting and lockout, secure server-side session management with high-entropy ids. Related weaknesses: CWE-287, CWE-295, CWE-306, CWE-798.

## A08:2021 Software and Data Integrity Failures
<!-- owasp_id: A08:2021 Software and Data Integrity Failures; topic: integrity; source: OWASP Top 10:2021 A08 Software and Data Integrity Failures - https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/ -->
Code and infrastructure that do not protect against integrity violations: updates without signature verification, untrusted CI/CD pipelines, and insecure deserialisation of untrusted data (pickle, yaml.load, Java serialisation), which can lead to remote code execution. Prevention: verify signatures, use trusted repositories, review code changes, and never deserialise untrusted data with formats that can instantiate arbitrary objects; use JSON with schema validation. Related weakness: CWE-502.

## A09:2021 Security Logging and Monitoring Failures
<!-- owasp_id: A09:2021 Security Logging and Monitoring Failures; topic: logging; source: OWASP Top 10:2021 A09 Security Logging and Monitoring Failures - https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/ -->
Without logging and monitoring, breaches cannot be detected. Log logins, access-control failures and input validation failures with enough context; make logs tamper-resistant and centrally stored; set up alerting. Do not log secrets or personal data, and neutralise untrusted input in log entries to prevent log injection (CWE-117).

## A10:2021 Server-Side Request Forgery
<!-- owasp_id: A10:2021 Server-Side Request Forgery; topic: ssrf; source: OWASP Top 10:2021 A10 Server-Side Request Forgery (SSRF) - https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/ -->
SSRF occurs when a web application fetches a remote resource without validating the user-supplied URL, letting an attacker reach internal services or cloud metadata endpoints (169.254.169.254). Prevention: validate and allow-list schemes, hosts and ports, resolve and block private and link-local addresses, do not follow redirects blindly, segment networks, and never return raw upstream responses to users. Related weakness: CWE-918.
