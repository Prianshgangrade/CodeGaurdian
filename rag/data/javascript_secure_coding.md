---
source: JavaScript Secure Coding Guide
kind: language_guide
topic: javascript secure coding
language: javascript
---
# JavaScript Secure Coding Guide

## Injection in databases
Use parameterised queries or an ORM with bound parameters (`client.query("SELECT * FROM users WHERE id = $1", [id])`); never concatenate input into SQL or NoSQL filters. For MongoDB reject objects where a string is expected (operators like `$ne` and `$where` injected through JSON bodies) by validating types with a schema library such as zod.

## Cross-site scripting
Prefer frameworks that escape by default (React, Vue). Avoid `innerHTML`, `document.write`, `dangerouslySetInnerHTML` and `v-html` with untrusted data; use `textContent`. Sanitise necessary HTML with DOMPurify and add a Content-Security-Policy header.

## eval and dynamic code
Never use `eval`, `new Function`, or `setTimeout` with a string on untrusted data. Parse JSON with `JSON.parse`, not `eval`. Avoid dynamic `require` or `import` of user-controlled module names.

## Command execution
In Node.js do not pass user input to `child_process.exec`; use `execFile` or `spawn` with an argument array and no shell, and validate arguments against an allow-list.

## Prototype pollution
Merging untrusted objects (`Object.assign`, deep merge, `lodash.merge` in old versions) can set `__proto__` or `constructor.prototype` and alter application behaviour. Reject those keys, create dictionaries with `Object.create(null)` or `Map`, and keep dependencies updated.

## Secrets and configuration
Do not hard-code API keys or tokens, and never ship secrets in front-end bundles: everything in the browser is public. Load secrets from environment variables or a secrets manager on the server, keep `.env` out of git, and rotate exposed keys.

## Authentication and tokens
Verify JWT signature, expiry, issuer and audience with a maintained library and an explicit algorithm allow-list (never accept `alg: none`). Store session tokens in `HttpOnly`, `Secure`, `SameSite` cookies rather than `localStorage`, and hash passwords with bcrypt or Argon2.

## Randomness and cryptography
`Math.random()` is not secure. Use `crypto.randomUUID()`, `crypto.randomBytes()` or `crypto.getRandomValues()` for tokens and ids, and the built-in `crypto` module or Web Crypto API with AES-GCM and SHA-256 or stronger.

## Dependencies
Run `npm audit` in CI, commit the lockfile, pin versions, avoid abandoned packages, and beware of typosquatting and install scripts. Use `npm ci` for reproducible builds.
