output "database_mount_path" {
  description = "Vault mount path for the PostgreSQL database secrets engine."
  value       = vault_mount.database.path
}

output "database_role_name" {
  description = "Vault role name used by the gateway to mint short-lived read-only DB credentials."
  value       = vault_database_secret_backend_role.customers_readonly.name
}

output "kubernetes_auth_role" {
  description = "Vault Kubernetes Auth role bound to the gateway ServiceAccount."
  value       = vault_kubernetes_auth_backend_role.gateway.role_name
}
