# GuardAxis local OpenBao development configuration (Q2.1 Loop 1).
# - Shamir seal/unseal (default when no `seal` stanza is configured).
# - Single-node Raft storage for local persistence only (NOT HA).
# - TLS enabled on API listener; host Compose publishes 127.0.0.1:8200 only.

ui = false
disable_mlock = true

storage "raft" {
  path    = "/openbao/file"
  node_id = "guardaxis-local-1"
}

listener "tcp" {
  address         = "0.0.0.0:8200"
  tls_disable     = false
  tls_cert_file   = "/openbao/tls/server.crt"
  tls_key_file    = "/openbao/tls/server.key"
  tls_min_version = "tls12"
}

api_addr     = "https://127.0.0.1:8200"
cluster_addr = "https://127.0.0.1:8201"
