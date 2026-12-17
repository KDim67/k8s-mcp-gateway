variable "argocd_chart_version" {
  description = "ArgoCD Helm chart version."
  type        = string
  default     = "7.8.2"
}

variable "argocd_namespace" {
  description = "Kubernetes namespace for ArgoCD control plane."
  type        = string
  default     = "argocd"
}

variable "gitops_repo_url" {
  description = "Git repository URL reconciled by ArgoCD."
  type        = string
  default     = "https://github.com/KDim67/k8s-mcp-gateway.git"
}

variable "kubeconfig_path" {
  description = "Path to kubeconfig for the target Kubernetes cluster."
  type        = string
  default     = "~/.kube/config"
}
