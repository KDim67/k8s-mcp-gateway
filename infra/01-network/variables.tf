variable "availability_zones" {
  description = "Two AWS availability zones for EKS subnet placement."
  type        = list(string)
  default     = ["eu-north-1a", "eu-north-1b"]

  validation {
    condition     = length(var.availability_zones) == 2
    error_message = "Exactly two availability zones are required for the lean EKS topology."
  }
}

variable "aws_region" {
  description = "AWS region for VPC provisioning."
  type        = string
  default     = "eu-north-1"
}

variable "cluster_name" {
  description = "EKS cluster name used for Kubernetes subnet discovery tags."
  type        = string
  default     = "k8s-mcp-gateway-eks"
}

variable "private_subnet_cidrs" {
  description = "CIDR blocks for private worker node subnets."
  type        = list(string)
  default     = ["10.20.10.0/24", "10.20.11.0/24"]
}

variable "project_name" {
  description = "Project tag prefix applied to network resources."
  type        = string
  default     = "k8s-mcp-gateway"
}

variable "public_subnet_cidrs" {
  description = "CIDR blocks for public subnets hosting the single NAT Gateway."
  type        = list(string)
  default     = ["10.20.0.0/24", "10.20.1.0/24"]
}

variable "vpc_cidr" {
  description = "Primary IPv4 CIDR block for the VPC."
  type        = string
  default     = "10.20.0.0/16"
}
