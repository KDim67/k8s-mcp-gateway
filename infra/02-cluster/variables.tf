variable "allowed_api_cidrs" {
  description = "CIDR blocks allowed to reach the EKS public API endpoint when enabled; never 0.0.0.0/0."
  type        = list(string)
  default     = ["10.20.0.0/16"]

  validation {
    condition     = !contains(var.allowed_api_cidrs, "0.0.0.0/0")
    error_message = "EKS public API endpoint must never be exposed to 0.0.0.0/0."
  }
}

variable "aws_region" {
  description = "AWS region hosting the EKS cluster."
  type        = string
  default     = "eu-north-1"
}

variable "cluster_name" {
  description = "Name of the Amazon EKS cluster."
  type        = string
  default     = "k8s-mcp-gateway-eks"
}

variable "enable_public_endpoint" {
  description = "Enable CIDR-restricted public access to the EKS API server for ephemeral validation."
  type        = bool
  default     = false
}

variable "gateway_namespace" {
  description = "Kubernetes namespace for the MCP security gateway ServiceAccount."
  type        = string
  default     = "mcp-gateway"
}

variable "gateway_service_account" {
  description = "Kubernetes ServiceAccount name bound via EKS Pod Identity."
  type        = string
  default     = "k8s-mcp-gateway"
}

variable "kubernetes_version" {
  description = "Kubernetes control-plane version for EKS."
  type        = string
  default     = "1.32"
}

variable "node_desired_size" {
  description = "Desired worker node count in the managed node group."
  type        = number
  default     = 2
}

variable "node_instance_types" {
  description = "EC2 instance types for EKS worker nodes."
  type        = list(string)
  default     = ["t3.medium"]
}

variable "private_subnet_ids" {
  description = "Private subnet IDs from infra/01-network."
  type        = list(string)

  validation {
    condition     = length(var.private_subnet_ids) >= 2
    error_message = "EKS requires at least two subnets across distinct availability zones."
  }
}

variable "project_name" {
  description = "Project tag prefix applied to cluster resources."
  type        = string
  default     = "k8s-mcp-gateway"
}
