mock_provider "aws" {
  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}

variables {
  private_subnet_ids = ["subnet-01111111111111111", "subnet-02222222222222222"]
}

run "provisions_hardened_eks_with_pod_identity" {
  command = plan

  assert {
    condition     = aws_kms_key.eks_secrets.enable_key_rotation == true
    error_message = "EKS secrets KMS key must enable automatic key rotation."
  }

  assert {
    condition     = aws_eks_cluster.main.vpc_config[0].endpoint_private_access == true
    error_message = "EKS private endpoint access must be enabled."
  }

  assert {
    condition     = aws_launch_template.eks_nodes.metadata_options[0].http_tokens == "required"
    error_message = "Worker nodes must enforce IMDSv2."
  }

  assert {
    condition     = aws_eks_addon.pod_identity_agent.addon_name == "eks-pod-identity-agent"
    error_message = "EKS Pod Identity agent addon must be installed."
  }

  assert {
    condition     = aws_eks_pod_identity_association.gateway.service_account == "k8s-mcp-gateway"
    error_message = "Pod Identity association must target the k8s-mcp-gateway ServiceAccount."
  }
}

run "rejects_open_public_api_cidr" {
  command = plan

  variables {
    enable_public_endpoint = true
    allowed_api_cidrs      = ["0.0.0.0/0"]
  }

  expect_failures = [
    var.allowed_api_cidrs,
  ]
}
