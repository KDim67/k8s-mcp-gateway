output "cluster_endpoint" {
  description = "API server endpoint of the Amazon EKS cluster."
  value       = aws_eks_cluster.main.endpoint
}

output "cluster_name" {
  description = "Name of the Amazon EKS cluster."
  value       = aws_eks_cluster.main.name
}

output "gateway_pod_identity_role_arn" {
  description = "IAM role ARN bound to the gateway ServiceAccount via EKS Pod Identity."
  value       = aws_iam_role.gateway_pod_identity.arn
}

output "kms_key_arn" {
  description = "KMS key ARN encrypting Kubernetes Secrets."
  value       = aws_kms_key.eks_secrets.arn
}
