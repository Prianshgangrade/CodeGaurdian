# GitHub App setup (real pull-request gating)

CodeGuardian gates pull requests through a **GitHub App**. When someone opens or updates a PR, GitHub calls our webhook; we scan the
changed files, post a `CodeGuardian AI` check run (with line annotations) and a review, and the PR is BLOCKED or APPROVED. Only
`github-mcp` holds the App credentials; the orchestrator is the only thing GitHub talks to.

You do the clicking on github.com (about 10 minutes); everything else is already in the repo. To see the whole flow **without** GitHub first,
run `python scripts/pr_demo.py` (a local stand-in for the GitHub API).

## 1. Make the orchestrator reachable
GitHub must be able to reach `POST https://<your-host>/webhooks/github`.
- **On the VM** (see [deploy-vm.md](deploy-vm.md)): point a DNS name at the VM and start with `docker compose -f docker-compose.yml -f docker-compose.https.yml --profile github up -d`.
  Caddy fetches the certificate. `http://<vm-ip>:8000/webhooks/github` also works for a quick test (GitHub allows it; turn SSL verification off in the App for that).
- **From your laptop** for a quick test: a dev tunnel (`devtunnel host -p 8000 --allow-anonymous`) or ngrok gives a public https URL.

## 2. Create the App
GitHub, Settings, Developer settings, GitHub Apps, **New GitHub App**:

| Field | Value |
|---|---|
| Name | `CodeGuardian AI <something unique>` |
| Homepage URL | anything (your repo URL) |
| Webhook | **Active**; URL `https://<your-host>/webhooks/github`; Secret = the `WEBHOOK_SECRET` value from the VM's `.env` |
| Repository permissions | **Checks: Read and write**, **Pull requests: Read and write**, **Contents: Read-only**, Metadata: Read-only (automatic) |
| Subscribe to events | **Pull request** |
| Where can this be installed | Only on this account |

Create it, then:
1. Note the **App ID** (top of the App page) -> `GITHUB_APP_ID`.
2. **Generate a private key** (downloads a `.pem`). Convert it to the one-line form for `.env` (newlines written as `\n`), without printing it anywhere else:
   `awk 'NF {sub(/\r/, ""); printf "%s\\n",$0;}' your-app.private-key.pem` and put the result in double quotes as `GITHUB_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----\n"`.
   Then delete the downloaded `.pem`. Never commit it or paste it in chat.
3. **Install App** on the repository (or account) you want to protect. The number at the end of the installation URL
   (`github.com/settings/installations/<number>`) is `GITHUB_INSTALLATION_ID`.

Put the three values (plus `WEBHOOK_SECRET`) in the VM's `.env`, then `docker compose --profile github up -d`.
Check: `curl http://localhost:8000/health` and `docker compose logs github-mcp` should show it started.

## 3. Make the check mandatory (branch protection)
The App can only report; GitHub's merge button is controlled by branch protection. On the repository: Settings, Branches, add a rule for `main`:
**Require status checks to pass before merging**, search for and tick **`CodeGuardian AI`**, and tick *Require branches to be up to date*.
Now a BLOCK keeps the merge button disabled until the check turns green.

## 4. Try it
Open a PR that adds `query = "SELECT * FROM users WHERE name = '%s'" % name` and `os.system(cmd)`. Within a couple of minutes the PR shows:
- a **CodeGuardian AI** check run with annotations on the vulnerable lines (conclusion `failure` = BLOCK),
- a review requesting changes,
- and the run in the UI under *Pull requests*, where a reviewer (reviewer key) can **Approve anyway** with a written reason. That re-publishes the check as success, and the override is recorded with the reviewer's name.

A docs-only PR is APPROVED, and lint-only findings give APPROVE_WITH_WARNINGS (check passes, warnings annotated).

## How decisions are made (so you can explain a BLOCK)
`common/gate.py` decides from `category` and `severity` only, with no model call: a critical or major vulnerability, bug or error blocks;
minor or info findings only warn. A scan failure, timeout, failed report validation or unreachable agent **blocks** (fail closed).

## Troubleshooting
| Symptom | Cause |
|---|---|
| App page, Advanced, Recent deliveries shows `401 BAD_SIGNATURE` | the App's webhook secret differs from `WEBHOOK_SECRET` in `.env` |
| Delivery `502 UPSTREAM_FAILED: could not create check run` | github-mcp is not running (start with `--profile github`), or wrong App ID / installation ID / key, or the App lacks **Checks: write** |
| Delivery `202 ignored` | event was not `pull_request` opened / synchronize / reopened |
| PR never leaves "in progress" | scan still running (PR budget `PR_TIMEOUT_SECONDS`, default 300 s); on timeout it blocks |
| Private repo clone fails | set `GITHUB_READ_TOKEN` (fine-grained token, Contents: read) for repo-mcp |
