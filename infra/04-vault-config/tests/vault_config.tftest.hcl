mock_provider "vault" {}

variables {
  db_root_password = "ephemeral-test-password"
}

run "configures_least_privilege_vault_resources" {
  command = plan

  assert {
    condition     = vault_database_secret_backend_role.customers_readonly.default_ttl == 300
    error_message = "Default DB credential TTL should be 300 seconds."
  }

  assert {
    condition     = tolist(vault_database_secret_backend_connection.customers_postgres.allowed_roles) == tolist(["customers-readonly"])
    error_message = "PostgreSQL connection must restrict allowed_roles to customers-readonly."
  }

  assert {
    condition     = vault_kubernetes_auth_backend_role.gateway.audience == "vault"
    error_message = "Kubernetes auth role must pin the JWT audience claim."
  }

  assert {
    condition     = contains(vault_kubernetes_auth_backend_role.gateway.bound_service_account_names, "k8s-mcp-gateway")
    error_message = "Kubernetes auth role must bind specifically to k8s-mcp-gateway."
  }
}

run "rejects_excessive_db_ttl" {
  command = plan

  variables {
    db_credential_default_ttl = 3600
  }

  expect_failures = [
    var.db_credential_default_ttl,
  ]
}
