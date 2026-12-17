mock_provider "helm" {}

run "installs_argocd_release_atomically" {
  command = plan

  assert {
    condition     = helm_release.argocd.namespace == "argocd"
    error_message = "ArgoCD must install into the argocd namespace."
  }

  assert {
    condition     = helm_release.argocd.atomic == true
    error_message = "ArgoCD bootstrap Helm release must be atomic."
  }

  assert {
    condition     = helm_release.argocd.create_namespace == true
    error_message = "ArgoCD bootstrap must create its namespace."
  }
}
