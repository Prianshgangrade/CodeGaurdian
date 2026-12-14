#!/usr/bin/env bash
# Deploy the 9 Container Apps (create-or-update; safe to re-run). Needs infra/provision.sh done and images pushed
# (infra/build_push.sh with the same --tag).
#   bash infra/deploy.sh [--dry-run] [--rg NAME] [--tag TAG]
#
# * orchestrator: external ingress, 1-5 replicas.  The other 8 apps: internal ingress, reachable at http://<app-name>.
# * One user-assigned identity (id-codeguard) is both the registry identity (AcrPull) and the app identity (Azure SDK auth).
# * Secrets are Key Vault references resolved by that identity - no secret value ever passes through this script.
#   Create these Key Vault secrets first (names are lowercase-hyphen): internal-api-key api-key reviewer-key webhook-secret
#   github-app-id github-installation-id github-private-key github-read-token
# * Azure Files share `work` is mounted at /work on repo-mcp (rw) and analysis-mcp (ro). Container Apps can only mount Azure Files
#   with a storage account key, which the script reads at run time into a shell variable (never printed or stored).
#   Use a Standard_LRS storage account for it (AZ_FILES_ACCOUNT, default AZ_STORAGE_NAME; Premium accounts cannot back SMB shares here).
set -euo pipefail
DRY=""; RG_ARG=""; TAG=""
while [ $# -gt 0 ]; do
  case "$1" in --dry-run) DRY=1 ;; --rg) RG_ARG="${2:?--rg needs a name}"; shift ;; --tag) TAG="${2:?--tag needs a value}"; shift ;;
  -h|--help) sed -n '2,15p' "$0"; exit 0 ;; *) echo "unknown option $1" >&2; exit 2 ;; esac; shift
done
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

RG="${RG_ARG:-$(getv AZ_RESOURCE_GROUP)}"; RG="${RG:-rg-codeguardian-dev}"
ACR="$(need AZ_ACR_NAME)"; CAE="$(getv AZ_CAE_NAME)"; CAE="${CAE:-cae-codeguardian}"
IDN="$(getv AZ_IDENTITY_NAME)"; IDN="${IDN:-id-codeguard}"; KV="$(need AZ_KEYVAULT_NAME)"
FILES_ACC="$(getv AZ_FILES_ACCOUNT)"; FILES_ACC="${FILES_ACC:-$(need AZ_STORAGE_NAME)}"
TAG="${TAG:-$(short_sha)}"; REG="$ACR.azurecr.io"; KVURL="https://$KV.vault.azure.net/secrets"

ID_RES="$(cap '<identity-resource-id>' az identity show -g "$RG" -n "$IDN" --query id -o tsv)"
ID_CLIENT="$(cap '<identity-client-id>' az identity show -g "$RG" -n "$IDN" --query clientId -o tsv)"
echo "# deploying tag $TAG from $REG into $CAE ($RG)"

# ---- Azure Files `work` share, registered in the environment
run az storage share-rm create --resource-group "$RG" --storage-account "$FILES_ACC" --name work --quota 50 -o none
FILES_KEY="$(cap '<storage-key>' az storage account keys list -g "$RG" -n "$FILES_ACC" --query '[0].value' -o tsv)"
run az containerapp env storage set --name "$CAE" --resource-group "$RG" --storage-name work \
    --azure-file-account-name "$FILES_ACC" --azure-file-account-key "$FILES_KEY" --azure-file-share-name work --access-mode ReadWrite -o none

# ---- per-app secrets (Key Vault references) and plain env
sec() { local s=""; for n in "$@"; do s+="${s:+ }$n=keyvaultref:$KVURL/$n,identityref:$ID_RES"; done; echo "$s"; }
ref() { local s=""; for pair in "$@"; do s+="${s:+ }${pair%%=*}=secretref:${pair##*=}"; done; echo "$s"; }

CHAT_DEP="$(getv CHAT_DEPLOYMENT)"; CHAT_DEP="${CHAT_DEP:-chat}"; EMBED_DEP="$(getv EMBED_DEPLOYMENT)"; EMBED_DEP="${EMBED_DEP:-embed}"
AGENT_MODE="$(getv AGENT_MODE)"; AGENT_MODE="${AGENT_MODE:-inprocess}"
COMMON="AZURE_CLIENT_ID=$ID_CLIENT AOAI_ENDPOINT=$(need AOAI_ENDPOINT) AOAI_API_VERSION=$(need AOAI_API_VERSION) \
CHAT_DEPLOYMENT=$CHAT_DEP EMBED_DEPLOYMENT=$EMBED_DEP SEARCH_ENDPOINT=$(need SEARCH_ENDPOINT) \
COSMOS_ENDPOINT=$(need COSMOS_ENDPOINT) BLOB_ACCOUNT_URL=$(need BLOB_ACCOUNT_URL) KEYVAULT_URL=https://$KV.vault.azure.net \
STORE_BACKEND=cosmos RAG_BACKEND=azure REPORT_BACKEND=blob WORK_DIR=/work \
REPO_MCP_URL=http://repo-mcp/mcp ANALYSIS_MCP_URL=http://analysis-mcp/mcp GITHUB_MCP_URL=http://github-mcp/mcp \
SCANNER_A2A_URL=http://scanner-agent VALIDATOR_A2A_URL=http://validator-agent REPORT_A2A_URL=http://report-agent \
REPORT_VALIDATOR_A2A_URL=http://report-validator-agent PRGATE_A2A_URL=http://pr-gate-agent AGENT_MODE=$AGENT_MODE"

# app-specific secret names and env (secret env keys point at the secret of the same lower-hyphen name)
secrets_for() { case "$1" in
  orchestrator)   sec internal-api-key api-key reviewer-key webhook-secret ;;
  github-mcp)     sec internal-api-key github-app-id github-installation-id github-private-key ;;
  repo-mcp)       sec internal-api-key github-read-token ;;
  *)              sec internal-api-key ;; esac; }
secretenv_for() { case "$1" in
  orchestrator)   ref INTERNAL_API_KEY=internal-api-key API_KEY=api-key REVIEWER_KEY=reviewer-key WEBHOOK_SECRET=webhook-secret ;;
  github-mcp)     ref INTERNAL_API_KEY=internal-api-key GITHUB_APP_ID=github-app-id GITHUB_INSTALLATION_ID=github-installation-id GITHUB_PRIVATE_KEY=github-private-key ;;
  repo-mcp)       ref INTERNAL_API_KEY=internal-api-key GITHUB_READ_TOKEN=github-read-token ;;
  *)              ref INTERNAL_API_KEY=internal-api-key ;; esac; }

# upsert: `az containerapp create` for a new app, `az containerapp update` for an existing one (same arguments).
upsert_app() { # name dir port kind
  local name="$1" port="$3" kind="$4" ingress=internal minr=1 maxr=2 verb=create
  [ "$kind" = app ] && { ingress=external; maxr=5; }
  [ -z "$DRY" ] && az containerapp show -g "$RG" -n "$name" >/dev/null 2>&1 && verb=update
  # shellcheck disable=SC2046
  if [ "$verb" = create ] || [ -n "$DRY" ]; then
    run az containerapp create --name "$name" --resource-group "$RG" --environment "$CAE" \
      --image "$REG/$name:$TAG" --registry-server "$REG" --registry-identity "$ID_RES" \
      --user-assigned "$ID_RES" --target-port "$port" --ingress $ingress \
      --min-replicas $minr --max-replicas $maxr --cpu 0.5 --memory 1Gi \
      --secrets $(secrets_for "$name") --env-vars PORT="$port" $COMMON $(secretenv_for "$name") -o none
  else
    run az containerapp secret set --name "$name" --resource-group "$RG" --secrets $(secrets_for "$name") -o none
    run az containerapp update --name "$name" --resource-group "$RG" --image "$REG/$name:$TAG" \
      --min-replicas $minr --max-replicas $maxr --set-env-vars PORT="$port" $COMMON $(secretenv_for "$name") -o none
  fi
}

# mount the `work` share (rw for repo-mcp, ro for analysis-mcp) with a small YAML patch
mount_work() { # app readonly(true|false)
  local f="${TMPDIR:-/tmp}/cg-mount-$1.yaml"   # fixed name: the dry-run output must be identical on every run
  cat > "$f" <<YAML
properties:
  template:
    containers:
      - name: $1
        image: $REG/$1:$TAG
        volumeMounts:
          - volumeName: work
            mountPath: /work
    volumes:
      - name: work
        storageType: AzureFile
        storageName: work
        mountOptions: $( [ "$2" = true ] && echo "ro" || echo "rw" )
YAML
  run az containerapp update --name "$1" --resource-group "$RG" --yaml "$f" -o none
  [ -z "$DRY" ] && rm -f "$f"
  return 0
}

while IFS='|' read -r name dir port kind; do
  upsert_app "$name" "$dir" "$port" "$kind"
  case "$name" in repo-mcp) mount_work repo-mcp false ;; analysis-mcp) mount_work analysis-mcp true ;; esac
done <<< "$SERVICES"

run az containerapp show --name orchestrator --resource-group "$RG" --query properties.configuration.ingress.fqdn -o tsv
echo "# next: set the GitHub App webhook URL to https://<fqdn>/webhooks/github, then bash infra/branch_protection.sh --repo owner/name"
