# Production: the reconciler's policy (pb-enroll.sh). Same shape as local/stack.sh's <s>-enroll.
# Placeholders: none. Mounts: pki_int (server CEL roles), approle-pb (server logins).
# WARNING: whoever holds this can write CEL roles in pki_int, i.e. mint any name pki_int can sign. It is as
# trusted as the CA operator.
path "pki_int/cel/roles" { capabilities = ["list"] }
path "pki_int/cel/roles/+" { capabilities = ["create", "update", "read", "delete"] }
path "pki_int/cert/ca" { capabilities = ["read"] }
path "pki_int/certs" { capabilities = ["list"] }
path "pki_int/cert/+" { capabilities = ["read"] }
path "auth/approle-pb/role" { capabilities = ["list"] }
path "auth/approle-pb/role/+" {
  capabilities = ["create", "update", "read", "delete"]
  # Values match as strings; pb-enroll sends exactly these (crates/pb-enroll/src/lib.rs approle_body).
  required_parameters = ["token_policies", "bind_secret_id", "token_no_default_policy", "token_bound_cidrs", "secret_id_bound_cidrs"]
  allowed_parameters = {
    "role_id" = []
    "token_policies" = ["pb-server-sign"]
    "bind_secret_id" = ["false"]
    "token_no_default_policy" = ["true"]
    "token_type" = ["service"]
    "token_bound_cidrs" = []
    "secret_id_bound_cidrs" = []
    "token_ttl" = []
    "token_max_ttl" = []
  }
}
path "auth/approle-pb/role/+/role-id" { capabilities = ["read"] }
