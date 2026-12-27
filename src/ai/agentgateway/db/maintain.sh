#!/bin/sh
# ═══════════════════════════════════════════════════════════════════════════
# papAIa — agentgateway-db-maintenance
# by Fidonis GmbH · https://fidonis.de
# ═══════════════════════════════════════════════════════════════════════════
# Against agentgateway-db, two files: setup.sql as the superuser (the roles, their rights and
# the trigger of the request log) and maintain.sql as the owner of the request log (its
# retention, PAPAIA_MODEL_USAGE_RETENTION_DAYS, default 90, and the erasures of persons
# again). Once an hour; every 15 seconds until agentgateway has made its table, or after a
# failed run. While the last run of setup.sql succeeded, the file of $ready_mark stands
# (ready.sh). A password file that cannot be read is reported and read again: the script
# does not end, and it never hands psql an empty password.
set -eu

days="${PAPAIA_MODEL_USAGE_RETENTION_DAYS:-90}"
case "$days" in
    *[!0-9]* | 0* | "")
        echo "model usage: PAPAIA_MODEL_USAGE_RETENTION_DAYS must be a whole number of days, 1 or more" >&2
        exit 1
        ;;
esac
ready_mark=/tmp/papaia-roles-ready

# secret NAME: the password of the file, or a failure when it is unreadable or empty.
secret() {
    value="$(cat "/run/secrets/$1" 2>/dev/null)" && [ -n "$value" ] && printf '%s' "$value"
}

# run USER PASSWORD FILE [psql arguments]
run() {
    user="$1" password="$2" file="$3"
    shift 3
    PGPASSWORD="$password" psql -h agentgateway-db -U "$user" -d agentgateway -X -q -At \
        "$@" -f "/opt/papaia-db/$file"
}

trap 'exit 0' TERM INT
rm -f "$ready_mark"
said=""
while :; do
    pause=15
    # setup.sql reads the other two files itself: an unreadable one would set an empty
    # password.
    if ! superuser="$(secret agentgateway_db_password)" \
            || ! server="$(secret agentgateway_server_password)" \
            || ! secret agentgateway_replay_password >/dev/null; then
        rm -f "$ready_mark"
        now="a password file cannot be read"
    elif ! run agentgateway "$superuser" setup.sql >/dev/null; then
        rm -f "$ready_mark"
        now="the roles of the database were not set up"
    else
        : > "$ready_mark"
        if ! ready="$(run agentgateway_server "$server" maintain.sql -v days="$days")"; then
            now="the database was not maintained"
        elif [ "$ready" = t ]; then
            pause=3600
            now="rows older than $days days are deleted"
        else
            now="waiting for the request log"
        fi
    fi
    [ "$now" = "$said" ] || echo "model usage: $now"
    said="$now"
    sleep "$pause" &
    wait $!
done
