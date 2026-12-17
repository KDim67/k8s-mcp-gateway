output "argocd_namespace" {
  description = "Kubernetes namespace where ArgoCD was installed."
  value       = helm_release.argocd.namespace
}

output "argocd_release_name" {
  description = "Helm release name for the ArgoCD bootstrap."
  value       = helm_release.argocd.name
}
