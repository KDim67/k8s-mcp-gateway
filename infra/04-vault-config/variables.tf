variable "db_connection_url" {
  description = "PostgreSQL connection URL template for Vault Database Secrets Engine."
  type        = string
  default     = "postgresql://{{username}}:{{password}}@postgres.mcp-testbed.svc.cluster.local:5432/customers?sslmode=disable"
}

variable "db_credential_default_ttl" {
  description = "Default TTL in seconds for dynamically generated PostgreSQL roles."
  type        = number
  default     = 300

  validation {
    condition     = var.db_credential_default_ttl >= 60 && var.db_credential_default_ttl <= 600
    error_message = "Dynamic DB credential TTL must stay between 60 and 600 seconds."
  }
}

variable "db_credential_max_ttl" {
  description = "Maximum TTL in seconds for dynamically generated PostgreSQL roles."
  type        = number
  default     = 600

  validation {
    condition     = var.db_credential_max_ttl >= 60 && var.db_credential_max_ttl <= 900
    error_message = "Maximum dynamic DB credential TTL must stay between 60 and 900 seconds."
  }
}

variable "db_root_password" {
  description = "PostgreSQL root password passed as a write-only attribute so it never enters Terraform state."
  type        = string
  sensitive   = true
  ephemeral   = true
}

variable "db_root_password_version" {
  description = "Version counter bumped when rotating the write-only PostgreSQL root password."
  type        = number
  default     = 1
}

variable "db_root_username" {
  description = "PostgreSQL administrative username used by Vault to mint dynamic roles."
  type        = string
  default     = "postgres"
}

variable "gateway_namespace" {
  description = "Kubernetes namespace running the MCP security gateway."
  type        = string
  default     = "mcp-gateway"
}

variable "gateway_service_account" {
  description = "Kubernetes ServiceAccount name bound to the Vault gateway role."
  type        = string
  default     = "k8s-mcp-gateway"
}

variable "kubernetes_ca_cert" {
  description = "Optional PEM-encoded Kubernetes CA certificate; empty uses in-cluster Vault discovery."
  type        = string
  default     = ""
}

variable "kubernetes_host" {
  description = "Kubernetes API server URL reachable from Vault."
  type        = string
  default     = "https://kubernetes.default.svc.cluster.local:443"
}

variable "vault_address" {
  description = "Vault HTTP API address."
  type        = string
  default     = "http://127.0.0.1:8200"
}

variable "vault_auth_audience" {
  description = "Pinned JWT audience claim required for Kubernetes ServiceAccount authentication to Vault."
  type        = string
  default     = "vault"
}
