Set-StrictMode -Version Latest
# Native CLIs like kind and docker write normal progress to stderr, so check $LASTEXITCODE explicitly.
$ErrorActionPreference = "Continue"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ClusterName = "k8s-mcp-gateway-dev"
$RegistryName = "k8s-mcp-registry"
$RegistryPort = 5001
$MinioName = "k8s-mcp-minio"
$MinioImage = "cgr.dev/chainguard/minio:latest"
$McImage = "cgr.dev/chainguard/minio-client:latest"
$CalicoManifest = "https://raw.githubusercontent.com/projectcalico/calico/v3.29.3/manifests/calico.yaml"

function Assert-LastExit([string]$Message) {
    if ($LASTEXITCODE -ne 0) {
        throw "$Message (exit code $LASTEXITCODE)"
    }
}

function Ensure-Container([string]$Name, [scriptblock]$StartBlock) {
    $state = docker ps -a --filter "name=^/${Name}$" --format '{{.State}}'
    Assert-LastExit "Failed querying container $Name"
    if ($state -eq "running") {
        Write-Output "[OK] Container $Name already running"
        return
    }
    if (-not [string]::IsNullOrWhiteSpace($state)) {
        docker start $Name | Out-Null
        Assert-LastExit "Failed to start existing container $Name"
        Write-Output "[OK] Started existing container $Name"
        return
    }
    & $StartBlock
    Assert-LastExit "Failed to create container $Name"
    Write-Output "[OK] Created container $Name"
}

try {
    # 1. Local OCI registry so Cosign image signatures survive push/pull into kind.
    Ensure-Container $RegistryName {
        docker run -d --restart=always `
            -p "127.0.0.1:${RegistryPort}:5000" `
            --name $RegistryName `
            registry:2 | Out-Null
    }

    # 2. Local MinIO for Terraform S3 backend with native use_lockfile conditional writes.
    Ensure-Container $MinioName {
        docker run -d --restart=always `
            -p "127.0.0.1:9000:9000" `
            -p "127.0.0.1:9001:9001" `
            -e "MINIO_ROOT_USER=minioadmin" `
            -e "MINIO_ROOT_PASSWORD=minioadmin" `
            --name $MinioName `
            $MinioImage server /data --console-address ":9001" | Out-Null
    }

    # 3. Create kind cluster with default CNI disabled.
    $clusters = @(kind get clusters)
    if (-not ($clusters -contains $ClusterName)) {
        Write-Output "[...] Creating kind cluster $ClusterName"
        kind create cluster --config (Join-Path $ScriptDir "kind-config.yaml")
        Assert-LastExit "kind create cluster failed"
    } else {
        Write-Output "[OK] kind cluster $ClusterName already exists"
    }

    # 4. Wire local registry into kind network and every node's containerd certs.d.
    $connected = docker inspect -f '{{json .NetworkSettings.Networks.kind}}' $RegistryName
    Assert-LastExit "Failed inspecting network state for $RegistryName"
    if ($connected -eq "null") {
        docker network connect kind $RegistryName
        Assert-LastExit "Failed to attach $RegistryName to kind network"
    }

    $hostsToml = @"
[host."http://${RegistryName}:5000"]
"@
    $nodes = kind get nodes --name $ClusterName
    Assert-LastExit "Failed to list kind nodes"
    foreach ($node in $nodes) {
        docker exec $node mkdir -p "/etc/containerd/certs.d/localhost:${RegistryPort}"
        Assert-LastExit "Failed creating certs.d on $node"
        $hostsToml | docker exec -i $node sh -c "cat > /etc/containerd/certs.d/localhost:${RegistryPort}/hosts.toml"
        Assert-LastExit "Failed writing hosts.toml on $node"
    }

    $registryConfigMap = @"
apiVersion: v1
kind: ConfigMap
metadata:
  name: local-registry-hosting
  namespace: kube-public
data:
  localRegistryHosting.v1: |
    host: "localhost:${RegistryPort}"
    help: "https://kind.sigs.k8s.io/docs/user/local-registry/"
"@
    $registryConfigMap | kubectl apply -f - | Out-Null
    Assert-LastExit "Failed applying local-registry-hosting ConfigMap"

    # 5. Install Calico CNI so Kubernetes NetworkPolicy is enforced locally.
    Write-Output "[...] Installing Calico CNI"
    kubectl apply -f $CalicoManifest | Out-Null
    Assert-LastExit "Failed applying Calico manifest"

    kubectl -n kube-system rollout status daemonset/calico-node --timeout=180s
    Assert-LastExit "Calico daemonset did not become ready"
    kubectl -n kube-system rollout status deployment/coredns --timeout=120s
    Assert-LastExit "CoreDNS did not become ready"

    # 6. Create Terraform state bucket in MinIO once API is reachable.
    $ready = $false
    for ($i = 0; $i -lt 20; $i++) {
        try {
            $resp = Invoke-WebRequest -Uri "http://127.0.0.1:9000/minio/health/live" -UseBasicParsing -TimeoutSec 2
            if ($resp.StatusCode -eq 200) { $ready = $true; break }
        } catch {
            Start-Sleep -Seconds 1
        }
    }
    if (-not $ready) {
        throw "MinIO did not become healthy on http://127.0.0.1:9000"
    }

    docker run --rm --network "container:${MinioName}" `
        -e "MC_HOST_local=http://minioadmin:minioadmin@127.0.0.1:9000" `
        $McImage mb --ignore-existing local/k8s-mcp-gateway-tfstate | Out-Null
    Assert-LastExit "Failed to create MinIO bucket k8s-mcp-gateway-tfstate"

    Write-Output "[OK] Local platform ready: kind ($ClusterName + Calico), registry (localhost:$RegistryPort), MinIO (localhost:9000)"
}
catch {
    Write-Error "Bootstrap failed: $_"
    exit 1
}
