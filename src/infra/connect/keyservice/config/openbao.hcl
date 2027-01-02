# Configuration of the key service of the connection registry (profile
# `connect-keyservice`, ADR 0062). Read-only in the container; nothing in it is a secret.
#
# The seal is the default one: the master key is split into Shamir shares that only the
# operators hold, and the store starts sealed after every restart. No auto unseal is
# configured (docs/connect-keys.md, "Why the store is unsealed by hand").

ui = false

# No mlock: the container has no capability for it. Keep the swap of the host off or
# encrypted, so that the keys in memory are never written to disk.
disable_mlock = true

# One node. Raft is the integrated storage of OpenBao; a single node needs no peer.
api_addr     = "https://connect-keyservice:8200"
cluster_addr = "https://connect-keyservice:8201"

storage "raft" {
  path    = "/openbao/file"
  node_id = "connect-keyservice"
}

# TLS 1.3 with the certificate of the platform PKI (src/infra/connect/keyservice/pki.yaml).
# The listener is on the registry's network only; it is published nowhere. The callers
# authenticate with a token, so no client certificate is asked for.
listener "tcp" {
  address         = "0.0.0.0:8200"
  cluster_address = "127.0.0.1:8201"
  tls_cert_file   = "/run/papaia/tls/tls.crt"
  tls_key_file    = "/run/papaia/tls/tls.key"
  tls_min_version = "tls13"
}

# The audit log, declared here: OpenBao 2.7 does not enable audit devices through its API.
# It goes to standard output, so it is in the container's log (rotated like every other) and
# names each request with hashed values. `log_raw` is never set: a raw log would hold the
# data of every request.
audit "file" "stdout" {
  description = "Audit log of the key service, in the container's log"
  options {
    file_path = "stdout"
  }
}

telemetry {
  disable_hostname = true
}
