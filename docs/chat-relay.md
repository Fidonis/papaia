# Chat relay

`papaia-chat-relay` is the only way from the chat to a tool server outside the suite
(`trust: addon` in the platform catalog). LibreChat sends every tool server the signed-in
person's access token, and that token carries the audience of every suite server the chat
calls; a server outside the suite must never receive it. The relay takes that token,
exchanges it at the identity provider for a token with exactly the add-on's audience and
forwards the call with the exchanged token. The decision, the alternatives and the
security assessment are in
[ADR 0029](adr/0029-reach-a-tool-server-outside-the-suite-through-a-core-chat-relay.md).

The relay is part of the profile `librechat` and runs the core's own image
`ghcr.io/fidonis/papaia-chat-relay` (one standard-library Python file,
`src/infra/chat-relay/relay.py`). Without an allowed add-on it refuses every call.

The chat is optional (`papaia-ctl setup --no-librechat`). While it is off the relay does
not run and its client is not in the realm: a confirmed opt-in waits, and the realm sync
says so. Switched on again, the waiting opt-ins are served at once. The realm policy
`chat-relay` names the chat clients that run (`lib/chat_relay.py`, `chat_clients`).

## The path of one call

```
LibreChat ──(chat token: aud ∋ papaia-chat-relay, azp librechat)──▶ papaia-chat-relay
papaia-chat-relay ──(token exchange, scope=aud-<audience>)──▶ Keycloak
papaia-chat-relay ──(exchanged token: aud = <audience>, azp papaia-chat-relay)──▶ add-on
```

```
POST http://papaia-chat-relay:8080/servers/<audience>/mcp
Authorization: Bearer <the person's chat token>
Content-Type: application/json
X-Papaia-Correlation-Id: <optional, 1 to 64 of A-Z a-z 0-9 ->
```

| Step | Rule |
|---|---|
| Chat token | Signed with one of the realm's keys (RS256 only), issuer `OIDC_ISSUER`, not expired (30 s clock skew), `aud` contains `papaia-chat-relay`. A bad, foreign, unsigned or expired token: 401 `token_invalid`, no audit row (it names nobody). `azp` other than `librechat`, or a token without a session (`sid`, a service account): 403 `token_invalid` with an audit row. |
| Target | Only an audience on the relay's list (`servers.json`, below). Any other audience, the relay itself, or a missing or malformed list: 403 `not_allowed`, before any exchange. |
| Methods | `initialize`, `ping` and `tools/list` are answered by the relay itself; `notifications/initialized` and `notifications/cancelled` are acknowledged (202). `tools/list` lists exactly the tools of the list, with their title, description and `input_schema`, so the add-on cannot change what the model sees. Every other method (resources, prompts, sampling, elicitation, roots, batches) is refused, and unknown fields of the JSON-RPC envelope are refused. |
| Tool call | The tool must be on the list (`tool_not_declared`) and its arguments must match the declared `input_schema` (`invalid_arguments`); both are checked before any token is exchanged. A schema keyword the relay does not check (for example `$ref`) fails closed. |
| Exchange | RFC 8693 at `https://keycloak:8443/realms/papaia/protocol/openid-connect/token` as the client `papaia-chat-relay` with `private_key_jwt` (ES256): `subject_token` the chat token, `requested_token_type` access token, `scope` exactly the one `aud-<audience>` scope of the list (built with the kit's `exchange_scope`). The answer must be one Bearer access token without a refresh token; the token must check against the realm's keys and carry exactly the target as `aud`, `papaia-chat-relay` as `azp`, the person's `sub` and at most 300 s of lifetime. Anything else: `exchange_refused`; no answer: `idp_unavailable`. |
| Forwarding | To the address of the list, with `Authorization: Bearer <exchanged token>` and `X-Papaia-Correlation-Id`, nothing else of the incoming request. One MCP session per call (`initialize`, `notifications/initialized`, `tools/call`, closed afterwards); JSON or event-stream answers. No redirect is followed, no proxy is used. |
| Limits | Request body 1 MiB (413), answer of the add-on 8 MiB (`response_too_large`), 60 s per call (`upstream_timeout`), 60 requests per minute per person and add-on (429 `rate_limited` with `Retry-After`), at most 128 requests at a time (503 `busy` with `Retry-After`). The 60 s hold for the whole call, however slowly the add-on sends its headers or body: at the deadline the relay shuts the connection down. The token endpoint and the key set get 10 s the same way, the closing `DELETE` at most 5 s within the call's 60 s. Nothing is retried. |
| Failure | Every failure ends the call with a JSON-RPC error whose `data.error_code` names the reason. Nothing falls back to a direct call or to the chat token. |

The relay keeps no token beyond the call it serves: no cache, no file, no log line.

## The list of allowed servers

`$PAPAIA_CONFIG_DIR/chat-relay/servers.json`, mounted read-only into the relay alone and
read again when it changes. The core writes it (mode 0600, replaced atomically) from the
operator's opt-ins (below) at every decision, at `addon stop` and at every render
(`papaia-ctl start`, the add-on commands); without a served opt-in there is no file.
`papaia-ctl start` creates the folder. Format `papaia.chat-relay-servers/1`, every field
required, unknown fields refused, at most 12 servers:

```json
{
  "format": "papaia.chat-relay-servers/1",
  "servers": [
    {
      "audience": "mcp-paperless",
      "scope": "aud-mcp-paperless",
      "addon": "paperless-connect",
      "catalog_id": "paperless-connect.mcp",
      "address": "http://paperless-connect:8000/mcp",
      "data_class_max": "confidential",
      "tools": [
        {
          "name": "search_documents",
          "title": "Search documents",
          "description": "Full text search over the documents the person may read.",
          "input_schema": {"type": "object", "properties": {"query": {"type": "string"}},
                           "required": ["query"], "additionalProperties": false},
          "effect": "read",
          "data_class_max": "confidential"
        }
      ]
    }
  ]
}
```

Address, audience, scope and tools come from the add-on's catalog entry, never from a
request. A list that does not check makes the relay refuse every call (stderr names the
reason).

## The operator's opt-in

```bash
tools/papaia-ctl addon chat allow  <addon> [--approve=<audience>]
tools/papaia-ctl addon chat revoke <addon>
tools/papaia-ctl addon chat list   [--json]
```

| Step | Rule |
|---|---|
| Who may be allowed | An installed, active add-on with an app network (`networks.app_network`) whose catalog entries hold exactly one tool server for persons (`kind: mcp`, identity `person`, an address and a registered audience) with at least one operation `via: tools`, each with an object `input_schema`. Refused with a reason and an audit row: a module of the suite (`suite_module`, it needs no opt-in), a name that is not installed (`unknown_addon`), an add-on that puts `librechat` on one of its networks (`attaches_chat`), an audience that is itself a client with token exchange (`exchange_client`), anything else the relay cannot serve (`not_eligible`). A malformed name is refused before anything is read. |
| What is shown | The add-on, its catalog entry, its audience, each tool with its effect and data class, the data class cap (the highest `data_class_max` of the tools) and whether a second host account must approve (only while `approvals.four_eyes` is on). The approval names the audience that was shown (`--approve=<audience>`, asked for on a terminal); another audience is refused (`approval_mismatch`). `-y` is refused. |
| What is recorded | The pairing `papaia-chat-relay` → `<audience>` in `security/pairings.yaml` with the effects of the tools: `read` and `check` as `r`, `write` and `send` as `w`, `delete` as `d`. The add-on's trust level and catalog entry do not change. |
| Second person | While `approvals.four_eyes` is on (always in the profile `kritis`) every opt-in waits until another host account runs `addon chat allow <addon>`; the account that asked is refused (`same_person`). While it is off (the default) the opt-in takes effect at once; one with `w` or `d` is audited as `selbstfreigabe` and waits for a second host account again once the setting is on (ADR 0047). `pairing approve` and `pairing revoke` refuse the relay, and so does the bill of materials: the opt-in has this one path. |
| Served | A confirmed opt-in of a running add-on whose tools still have the recorded effects is on the relay's list and gets a chat entry: named after the audience, `url` `http://papaia-chat-relay:8080/servers/<audience>/mcp`, the catalog entry's title, its description ending with `Data class up to: <cap>.`, the person's token as for every chat entry. No audience mapper of the add-on's audience goes on `librechat`. An add-on that now declares other effects (an upgrade added a write tool) is not served until it is revoked and allowed again. |
| Revoke | `addon chat revoke <addon>` removes the pairing in any state and writes the list at once: the relay refuses the add-on from that moment. `addon uninstall` removes the pairing too, `addon stop` and `addon remove` take the add-on off the list while the opt-in stays. The chat entry follows at the next render, the relay's scope at the next realm sync (`papaia-ctl start` runs both). |
| Audit | One `papaia.audit/1` row of `papaia-ctl/chat-relay` per decision and per refusal: `chat_relay.allow` (a request that waits, or an opt-in that takes effect), `chat_relay.approve`, `chat_relay.revoke`; event `exchange_right_changed`, `sub` the host account, `object_ref` `addon`/`<addon>`, `catalog_id` the entry, `data_class` the cap, `result` and `error_code`. Each write or removal of the list is one row `chat_relay.list_write` (`object_ref` `file`/`chat-relay/servers.json`) with the correlation id of the decision that caused it. |

`addon chat list` shows each opt-in with its add-on, audience, effects and state
(`allowed`, `waiting for approval`, or `allowed, not served` with the reason, for example
a stopped add-on).

## Identity provider

The realm sync (`papaia-ctl realm sync`) keeps, while at least one opt-in is confirmed
(a pairing of `papaia-chat-relay` with an add-on's audience in
`security/pairings.yaml`):

- the client `papaia-chat-relay` (owner `papaia`): token exchange on, no refresh token for
  an exchange, `fullScopeAllowed: false`, no sign-in of persons (no standard flow), no
  `client_credentials`, no password grant, `private_key_jwt` with the public key of
  `$PAPAIA_CONFIG_DIR/security/chat-relay/private-key.pem` (made by `papaia-ctl start`,
  0600, mounted into the relay alone), the attribute `papaia.chat-relay=true`;
- its optional scopes: exactly the `aud-*` scopes of the confirmed opt-ins, at most 12; no
  default `aud-*` scope;
- the audience mapper `papaia-chat-relay-audience` on the `librechat` client, so the chat
  token reaches the relay; no other client or scope may name the relay as an audience, and
  there is no scope `aud-papaia-chat-relay`;
- the client policy `chat-relay` (grant type token exchange and `papaia.chat-relay=true`)
  with the profile `chat-relay`: the subject token's `azp` must be `librechat`. The
  one-audience policies `papaia-one-aud-<x>-<y>` apply to the relay like to every managed
  client, so an exchange for two add-ons at once is refused by Keycloak too.

When the last opt-in goes, the next sync deletes the client, its policy and the mapper. A
pairing that names the relay with an audience served here but not by an add-on outside the
suite (a suite server, a core audience, an add-on that attaches `librechat` to one of its
networks, a server without persons) stops the sync before any write; an audience that is
not installed only waits. The relay's own audience can never be paired.

## Network

`papaia-chat-relay-net` (`internal: true`) holds `librechat` and the relay alone. The relay
reaches Keycloak on `papaia-net`. It reaches a served add-on on that add-on's app network
(`networks.app_network` of its manifest; an add-on without one cannot be allowed): for each
served add-on the core writes `overrides/docker-compose.chat-relay-<addon>.override.yml`
(mode 0644, one audit row `chat_relay.override_write` per write or removal), which puts the
relay alone on that network; `librechat` never joins it. The override goes when the add-on
is no longer served, and `papaia-ctl start` leaves it out while the add-on's network does not
exist, so a stopped add-on never keeps the relay from the others. It publishes no port, runs as the user
that owns the configuration directory on a read-only file system without capabilities, and
no add-on may attach it (`papaia-ctl addon check` refuses such a manifest).

## Audit

Every request with a verified identity for an add-on is one `papaia.audit/1` row on
stdout (the container log): writer `papaia-chat-relay`, event `operation`, role `caller`,
`sub` the person, `azp` `librechat`, `aud` the add-on's audience, `catalog_id` the
add-on's entry, `operation` `chat_relay.tool_call` (for `tools/call`) or
`chat_relay.session` (the other methods), `object_ref` `tool`/`<add-on>/<tool>`, the
declared `effect` and `data_class_max` of the tool, `result` (`allowed`, `denied`,
`error`), `error_code` and the correlation id. A valid `X-Papaia-Correlation-Id` is kept,
sent to the add-on and returned; any other value is replaced by a new one. A row never
holds a token, the arguments or the result. A tool call is not forwarded while the stream
cannot be written (`audit_unavailable`).

## Operation

| Situation | What to check |
|---|---|
| Every call `not_allowed` | `servers.json` missing or malformed (the relay's log names the reason), or the add-on is not allowed. |
| `exchange_refused` | The relay's client or its scope is missing: run `papaia-ctl realm sync` and read its notes (`no key file`, pairing waiting for approval). |
| `idp_unavailable` | Keycloak is not reachable on `papaia-net`, or the CA bundle does not match. |
| `upstream_unavailable`, `upstream_timeout` | The add-on is stopped, not on a network the relay reaches, or slower than 60 s. |
| `busy` | 128 requests are already in progress; the chat retries after `Retry-After`. Persistent: an add-on answers slowly for many persons at once. |

With `external_oidc` the core does not manage the realm. In a Keycloak realm
`papaia-ctl realm external apply` creates the client, the scope `aud-<audience>` and the mapper
on the chat's client ([external-realm.md](external-realm.md)); the two policies, and everything
at another provider, are created by hand, and the relay refuses every call until the exchange answers as above. The relay takes
the realm from `OIDC_ISSUER` (`https://<host>[/prefix]/realms/<realm>`, any realm name) and
reaches a realm other than the bundled `papaia` at the issuer's own origin, for its keys and
the token exchange, trusting the system's certificate authorities as well as the core's own
CA. Before 1.11.0 it accepted only the realm `papaia` and restarted in a loop with an
external provider. The table's endpoints read `<issuer>/protocol/openid-connect/…` there.
