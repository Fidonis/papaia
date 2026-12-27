#!/bin/sh
# ═══════════════════════════════════════════════════════════════════════════
# papAIa — agentgateway-db-maintenance
# by Fidonis GmbH · https://fidonis.de
# ═══════════════════════════════════════════════════════════════════════════
# Runs maintain.sql against agentgateway-db: the retention of the request log
# (PAPAIA_MODEL_USAGE_RETENTION_DAYS, default 90), the erasures of persons again and the role
# of papaia-replay. Once an
# hour; every 15 seconds until agentgateway has made its table, or after a failed run.
set -eu

days="${PAPAIA_MODEL_USAGE_RETENTION_DAYS:-90}"
case "$days" in
    *[!0-9]* | 0* | "")
        echo "model usage: PAPAIA_MODEL_USAGE_RETENTION_DAYS must be a whole number of days, 1 or more" >&2
        exit 1
        ;;
esac
PGPASSWORD="$(cat /run/secrets/agentgateway_db_password)"
export PGPASSWORD

trap 'exit 0' TERM INT
said=""
while :; do
    if ready="$(psql -h agentgateway-db -U agentgateway -d agentgateway -X -q -At \
        -v days="$days" -f /opt/papaia-db/maintain.sql)"; then
        if [ "$ready" = t ]; then
            pause=3600
            now="rows older than $days days are deleted"
        else
            pause=15
            now="waiting for the request log"
        fi
    else
        pause=15
        now="the database was not maintained"
    fi
    [ "$now" = "$said" ] || echo "model usage: $now"
    said="$now"
    sleep "$pause" &
    wait $!
done
