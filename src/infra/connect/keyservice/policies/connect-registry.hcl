# Policy of the token of the running registry for its key provider `openbao`
# (docs/connect-keys.md). Written by `papaia-ctl connect-keys bootstrap`.
#
# The registry wraps the data key of every account with the master key (`encrypt`,
# `decrypt`, the account id is the context) and marks its journal with the HMAC key
# (`hmac`, `verify`, SHA-384). It may do nothing else: no `rewrap`, `rotate`, `config`,
# `export`, `backup`, `delete`, and no key but these two.

path "transit/encrypt/papaia-connect" {
  capabilities = ["update"]
}

path "transit/decrypt/papaia-connect" {
  capabilities = ["update"]
}

path "transit/hmac/papaia-connect-journal/sha2-384" {
  capabilities = ["update"]
}

path "transit/verify/papaia-connect-journal/sha2-384" {
  capabilities = ["update"]
}

# The token is periodic. The core renews it (`papaia-ctl connect-keys renew`, and its
# check `core/key-service`); the tokens are made without the default policy, so these
# two paths are allowed here.
path "auth/token/renew-self" {
  capabilities = ["update"]
}

path "auth/token/lookup-self" {
  capabilities = ["read"]
}
