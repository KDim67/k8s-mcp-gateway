resource "helm_release" "argocd" {
  name             = "argocd"
  repository       = "https://argoproj.github.io/argo-helm"
  chart            = "argo-cd"
  version          = var.argocd_chart_version
  namespace        = var.argocd_namespace
  create_namespace = true
  atomic           = true
  timeout          = 300

  values = [
    yamlencode({
      crds = {
        install = true
      }
      dex = {
        enabled = false
      }
      notifications = {
        enabled = false
      }
      server = {
        replicas = 1
      }
      configs = {
        repositories = {
          k8s-mcp-gateway-gitops = {
            url = var.gitops_repo_url
          }
        }
      }
    })
  ]
}
