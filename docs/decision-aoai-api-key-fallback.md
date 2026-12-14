# Decision D18: optional API-key fallback for Azure OpenAI (local development only)

Status: accepted by the project owner on 2026-12-14. Recorded in `context/01-architecture.md` (D18).
Related: `CLAUDE.md` "Security rules → Secretless", `common/tests/test_azure_clients.py` (COM-005).

## 1. What changed

CodeGuardian authenticates to every Azure service with Microsoft Entra ID (`DefaultAzureCredential`, i.e. `az login`
locally and the managed identity `id-codeguard` in Azure). No key, token or connection string was allowed anywhere.

We added **one exception**: when the environment variable `AOAI_API_KEY` is set, `common/azure_clients.py` authenticates
the **Azure OpenAI chat and embedding clients** with that key instead of an Entra token. When it is empty or absent,
nothing changes: Entra is used.

| Area | Before | After |
|---|---|---|
| Azure OpenAI (chat, embeddings) | Entra token only | Entra token, or `AOAI_API_KEY` if set |
| Cosmos DB, Blob, AI Search, Key Vault | Entra only | **unchanged, Entra only** |
| GitHub, internal service keys | unchanged | unchanged |

Files touched: `common/config.py` (new `aoai_api_key` setting, added to `SECRET_KEYS`), `common/azure_clients.py`
(`_aoai_auth`), `.env.example` (empty `AOAI_API_KEY=`), `context/01-architecture.md` (D18),
`common/tests/test_azure_clients.py` (COM-005 amended, see section 4).

## 2. Why

The developer's Azure account has the **Contributor** role on resource group `Demo`. Contributor manages resources but
has no data-plane access. Calling the model with Entra needs the role **Cognitive Services OpenAI User** on the
`FoundaryPriansh` account, and only an Owner or User Access Administrator can assign it. Our attempt failed:
`AuthorizationFailed ... roleAssignments/write`. Without that role, every live-LLM feature is blocked: the first real
scan, the validator and scanner baselines (SCN-009, VAL-007), the evaluation runs (EVL-004..006), the injection system
test (SEC-002), RAG embeddings, and the end-to-end tests.

The Foundry/OpenAI account has local (key) authentication enabled (`disableLocalAuth: false`), so a key works today
and the owner chose to use it so the build can proceed. Cosmos was unaffected because Cosmos data roles are assigned
through Cosmos's own RBAC, which the developer account could grant itself.

## 3. Why this is acceptable, and its limits

The "secretless" rule exists so that no credential leaks through code, images or git. The fallback keeps that goal:

- **Where the key lives:** only in the gitignored `.env` on the developer's machine. It is never in code, images, git,
  logs or reports. `.env` is already in `.gitignore`; the key is in `SECRET_KEYS`, so the logger masks it like every
  other secret (first 4 characters plus `***`).
- **Local-dev only:** Azure deployments use the managed identity and must leave `AOAI_API_KEY` unset. Do not put the key
  in Key Vault or Container Apps settings to "make it work"; get the role assigned instead.
- **Narrow scope:** one service (Azure OpenAI), one setting. No other client in `azure_clients.py` can take a key.
- **Blast radius:** an Azure OpenAI key allows model calls (cost) but not reading Cosmos data or Blob reports.
- **Exposure already happened once:** the first key was pasted into a chat. That key must be regenerated (portal →
  `FoundaryPriansh` → Keys and Endpoint → Regenerate). Only a regenerated key may be used.

Trade-offs accepted: a key is a bearer secret (anyone holding it can spend quota until it is rotated), it cannot be
attributed to a user in logs the way Entra sign-ins are, and it bypasses Conditional Access. This is why it is
restricted to a single developer machine.

## 4. The change to the COM-005 test

COM-005 originally asserted that the source of `azure_clients.py` contains none of: `api_key`, `AzureKeyCredential`,
`AZURE_OPENAI_API_KEY`, `AccountKey`, `list_keys`. That test is the guard for the secretless design, and project rules
say a test is never weakened to make code pass. The owner explicitly decided to amend it ("amend COM-005"). The
amendment narrows the exception instead of deleting the guard:

- Still banned everywhere: `AzureKeyCredential`, `AZURE_OPENAI_API_KEY`, `AccountKey`, `list_keys`.
- `api_key` is allowed **only inside `_aoai_auth`**; any other occurrence in the module fails the test.
- No client function may accept a parameter containing `key`.
- `search_client`, `cosmos_client`, `blob_service` and `secret_client` must not call `_aoai_auth`.
- New tests: with no key the client uses the Entra token provider; with the key set it uses the key;
  `AOAI_API_KEY` is in `SECRET_KEYS` (masked in logs).

`harness/features.json` and COM-005's `test_cmd` are unchanged; the feature still passes on its original command.

## 5. How to use it

1. Regenerate the Azure OpenAI key in the portal (the old one is compromised).
2. Put it in `.env` as `AOAI_API_KEY=<new key>`. Never paste it into chat, tickets or commits.
3. Run a scan locally. Clear the variable when you are done with the workaround.

## 6. How to remove it later

Once someone with Owner or User Access Administrator assigns **Cognitive Services OpenAI User** to the developer and
to `id-codeguard`: delete `AOAI_API_KEY` from `.env`, regenerate the key once more, and (optionally) revert D18 by
removing `_aoai_auth`, the `aoai_api_key` setting, and restoring the original COM-005 test. Verify with
`python harness/verify_azure.py chat-call`.
