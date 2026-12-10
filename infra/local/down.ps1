Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

$ClusterName = "k8s-mcp-gateway-dev"

Write-Output "[...] Deleting kind cluster $ClusterName"
kind delete cluster --name $ClusterName

foreach ($name in @("k8s-mcp-registry", "k8s-mcp-minio")) {
    $exists = docker ps -a --filter "name=^/${name}$" --format '{{.Names}}'
    if (-not [string]::IsNullOrWhiteSpace($exists)) {
        docker rm -f $name | Out-Null
    }
}

Write-Output "[OK] Local platform torn down"
