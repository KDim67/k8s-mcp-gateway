output "private_subnet_ids" {
  description = "List of private subnet IDs for EKS worker nodes."
  value       = [for s in aws_subnet.private : s.id]
}

output "public_subnet_ids" {
  description = "List of public subnet IDs for NAT and external ingress."
  value       = [for s in aws_subnet.public : s.id]
}

output "vpc_id" {
  description = "ID of the provisioned VPC."
  value       = aws_vpc.main.id
}
