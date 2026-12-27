#!/bin/sh
# ═══════════════════════════════════════════════════════════════════════════
# papAIa — health of agentgateway-db-maintenance
# by Fidonis GmbH · https://fidonis.de
# ═══════════════════════════════════════════════════════════════════════════
# Healthy while the last run of setup.sql succeeded (the mark of maintain.sh) and the
# gateway's own role can sign in with the password of the file and owns what it made.
set -eu

[ -e /tmp/papaia-roles-ready ]

PGPASSWORD="$(cat /run/secrets/agentgateway_server_password)"
export PGPASSWORD
answer="$(psql -h agentgateway-db -U agentgateway_server -d agentgateway -X -q -At -c "
    SELECT has_schema_privilege('public', 'CREATE') AND NOT EXISTS (
        SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tableowner <> current_user)")"
[ "$answer" = t ]
