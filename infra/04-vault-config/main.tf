resource "vault_auth_backend" "kubernetes" {
  type = "kubernetes"
  path = "kubernetes"
}

resource "vault_kubernetes_auth_backend_config" "cluster" {
  backend            = vault_auth_backend.kubernetes.path
  kubernetes_host    = var.kubernetes_host
  kubernetes_ca_cert = var.kubernetes_ca_cert != "" ? var.kubernetes_ca_cert : null
}

resource "vault_mount" "database" {
  path        = "database"
  type        = "database"
  description = "Dynamic short-lived PostgreSQL credentials for k8s-mcp-gateway"
}

resource "vault_database_secret_backend_connection" "customers_postgres" {
  backend       = vault_mount.database.path
  name          = "customers-postgres"
  allowed_roles = ["customers-readonly"]

  postgresql {
    connection_url          = var.db_connection_url
    username                = var.db_root_username
    password_wo             = var.db_root_password
    password_wo_version     = var.db_root_password_version
    password_authentication = "scram-sha-256"
    max_open_connections    = 10
    max_idle_connections    = 2
  }
}

resource "vault_database_secret_backend_role" "customers_readonly" {
  backend     = vault_mount.database.path
  name        = "customers-readonly"
  db_name     = vault_database_secret_backend_connection.customers_postgres.name
  default_ttl = var.db_credential_default_ttl
  max_ttl     = var.db_credential_max_ttl

  creation_statements = [
    "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';",
    "GRANT USAGE ON SCHEMA public TO \"{{name}}\";",
    "GRANT SELECT ON TABLE customers, ticket_customers TO \"{{name}}\";",
  ]

  revocation_statements = [
    "REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM \"{{name}}\";",
    "REVOKE USAGE ON SCHEMA public FROM \"{{name}}\";",
    "DROP ROLE IF EXISTS \"{{name}}\";",
  ]
}

resource "vault_policy" "gateway_customers_readonly" {
  name = "k8s-mcp-gateway-customers-ro"

  policy = <<-EOT
    path "${vault_mount.database.path}/creds/${vault_database_secret_backend_role.customers_readonly.name}" {
      capabilities = ["read"]
    }

    path "sys/leases/revoke" {
      capabilities = ["update"]
    }
  EOT
}

resource "vault_kubernetes_auth_backend_role" "gateway" {
  backend                          = vault_auth_backend.kubernetes.path
  role_name                        = "k8s-mcp-gateway"
  bound_service_account_names      = [var.gateway_service_account]
  bound_service_account_namespaces = [var.gateway_namespace]
  audience                         = var.vault_auth_audience
  token_ttl                        = 300
  token_max_ttl                    = 600
  token_policies                   = [vault_policy.gateway_customers_readonly.name]
}
