# Policy of the recovery token (docs/connect-keys.md). OpenBao starts the generation of a
# root token only for an authenticated caller. This token may start and finish that
# generation and nothing else, and finishing it takes a quorum of the key shares: the token
# alone is no access to the store. It is the door that the shares open.

path "sys/generate-root-token/attempt" {
  capabilities = ["create", "read", "update", "delete"]
}

path "sys/generate-root-token/update" {
  capabilities = ["update"]
}

path "auth/token/renew-self" {
  capabilities = ["update"]
}

path "auth/token/lookup-self" {
  capabilities = ["read"]
}
