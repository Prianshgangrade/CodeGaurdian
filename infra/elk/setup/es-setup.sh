#!/bin/sh
# One-shot job (service es-setup): prepares Elasticsearch before Logstash and Kibana start. Safe to run again.
# Creates: the retention policy, the index template (explicit mappings), a write-only role + user for Logstash, and the
# kibana_system password. Everything runs over the internal compose network; nothing here is published.
set -eu
ES=http://elasticsearch:9200
AUTH="elastic:${ELASTIC_PASSWORD}"
DIR=/setup/elasticsearch

call() { # method path body
  curl -sS -f -u "$AUTH" -H 'Content-Type: application/json' -X "$1" "$ES$2" --data-binary "$3" >/dev/null
  echo "ok: $1 $2"
}

until curl -s -f -u "$AUTH" "$ES/_cluster/health?wait_for_status=yellow&timeout=5s" >/dev/null; do
  echo "waiting for elasticsearch"; sleep 3
done

sed "s/__RETENTION_DAYS__/${RETENTION_DAYS:-14}/" "$DIR/ilm-policy.json" > /tmp/ilm-policy.json
call PUT /_ilm/policy/codeguardian-logs @/tmp/ilm-policy.json
call PUT /_index_template/codeguardian-logs @"$DIR/index-template.json"
call PUT /_security/role/codeguardian_writer @"$DIR/role-writer.json"
printf '{"password":"%s","roles":["codeguardian_writer"]}' "$ELK_SERVICE_PASSWORD" > /tmp/writer.json
call PUT /_security/user/codeguardian_writer @/tmp/writer.json
call PUT /_security/role/codeguardian_reader @"$DIR/role-reader.json"
printf '{"password":"%s","roles":["codeguardian_reader"]}' "$ELK_SERVICE_PASSWORD" > /tmp/reader.json
call PUT /_security/user/codeguardian_reader @/tmp/reader.json
printf '{"password":"%s"}' "$ELK_SERVICE_PASSWORD" > /tmp/kibana-system.json
call POST /_security/user/kibana_system/_password @/tmp/kibana-system.json
rm -f /tmp/writer.json /tmp/reader.json /tmp/kibana-system.json
echo "elasticsearch is ready for codeguardian-logs-*"
