#!/bin/sh
# ═══════════════════════════════════════════════════════════════════════════
# papAIa — health of agentgateway-db-maintenance
# by Fidonis GmbH · https://fidonis.de
# ═══════════════════════════════════════════════════════════════════════════
# The gateway starts only once it can sign in with its own role: setup.sql has made the
# role, given it the password of the file and made it the owner of what the gateway made.
set -eu

PGPASSWORD="$(cat /run/secrets/agentgateway_server_password)"
export PGPASSWORD
answer="$(psql -h agentgateway-db -U agentgateway_server -d agentgateway -X -q -At -c "
    SELECT has_schema_privilege('public', 'CREATE') AND NOT EXISTS (
        SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tableowner <> current_user)")"
[ "$answer" = t ]
