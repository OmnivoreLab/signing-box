# Production: what an enrolled server's login carries. Templated on the AppRole role name (= server_id), so
# a server's token can sign only on its own CEL role. Replace APPROLE_ACCESSOR with the accessor of
# auth/approle-pb (`bao read -field=accessor sys/auth/approle-pb`, auth_approle_<hex>).
path "pki_int/cel/sign/{{identity.entity.aliases.APPROLE_ACCESSOR.metadata.role_name}}.sign" { capabilities = ["create", "update"] }
path "pki_int/cert/ca" { capabilities = ["read"] }
path "pki_int/cert/ca_chain" { capabilities = ["read"] }
