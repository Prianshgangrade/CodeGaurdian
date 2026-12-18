#!/bin/sh
# One-shot job (service kibana-setup): waits for Kibana, imports the CodeGuardian data view, searches, visualizations and
# dashboard, and makes the dashboard the home page. Safe to run again (overwrite=true).
set -eu
KB=http://kibana:5601
AUTH="elastic:${ELASTIC_PASSWORD}"

until curl -s -f -u "$AUTH" "$KB/api/status" | grep -q '"level":"available"'; do
  echo "waiting for kibana"; sleep 5
done

out=$(curl -sS -f -u "$AUTH" -H 'kbn-xsrf: true' -F file=@/setup/kibana/codeguardian.ndjson "$KB/api/saved_objects/_import?overwrite=true")
echo "$out"
echo "$out" | grep -q '"success":true' || { echo "kibana import failed"; exit 1; }

curl -sS -f -u "$AUTH" -H 'kbn-xsrf: true' -H 'Content-Type: application/json' -X POST "$KB/api/kibana/settings" \
  -d '{"changes":{"defaultRoute":"/app/dashboards#/view/codeguardian-logs","timepicker:timeDefaults":"{\"from\":\"now-24h\",\"to\":\"now\"}"}}' >/dev/null
echo "kibana is ready: dashboards CodeGuardian - Logs and CodeGuardian - Traceability"
