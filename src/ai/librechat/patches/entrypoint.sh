#!/bin/sh
# papAIa startup wrapper for LibreChat.
# Runs initialisation scripts before starting the server.
set -e

cd /app

node /app/patches/agents-init.js
node /app/patches/prompts-init.js

# Both agents and prompts need ACL entries before they appear in the UI.
# LibreChat ships idempotent migration scripts for both; running them on
# every start keeps newly-bind-mounted YAMLs / MDs visible without manual
# kubectl-exec follow-up.
npm run migrate:agent-permissions --silent || true
npm run migrate:prompt-permissions --silent || true

# The server alone gets the patch for streamed answers without a role (stream-role.js),
# before what an operator passes to node in NODE_OPTIONS.
if [ -f /app/patches/stream-role.js ]; then
    export NODE_OPTIONS="--require /app/patches/stream-role.js${NODE_OPTIONS:+ $NODE_OPTIONS}"
fi

exec npm run backend
