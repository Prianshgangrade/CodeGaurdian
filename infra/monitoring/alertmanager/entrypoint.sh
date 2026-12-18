#!/bin/sh
# Runs Alertmanager with Slack routing when SLACK_WEBHOOK_URL is set, or a safe no-op receiver when unset.
set -eu
if [ -n "${SLACK_WEBHOOK_URL:-}" ]; then
  printf '%s' "$SLACK_WEBHOOK_URL" > /tmp/slack_webhook_url
  exec /bin/alertmanager --config.file=/etc/alertmanager/alertmanager-slack.yml --storage.path=/alertmanager "$@"
else
  echo "SLACK_WEBHOOK_URL not set: Alertmanager running in no-op mode (alerts stay in Prometheus/Grafana UI)" >&2
  exec /bin/alertmanager --config.file=/etc/alertmanager/alertmanager-noop.yml --storage.path=/alertmanager "$@"
fi
