Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

function Assert-LastExit([string]$Message) {
    if ($LASTEXITCODE -ne 0) {
        throw "$Message (exit code $LASTEXITCODE)"
    }
}

$tmpDir = Join-Path $env:TEMP "k8s-mcp-linkerd-certs"
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
    # Generate ephemeral ECDSA trust anchor and issuer certs without requiring step CLI on host.
    Write-Output "[...] Generating Linkerd mTLS trust anchor and issuer certificates"
    docker run --rm -v "${tmpDir}:/certs" --user 0 smallstep/step-cli:0.28.6 sh -c `
        "step certificate create root.linkerd.cluster.local /certs/ca.crt /certs/ca.key --profile root-ca --no-password --insecure --force --not-after=87600h && step certificate create identity.linkerd.cluster.local /certs/issuer.crt /certs/issuer.key --profile intermediate-ca --no-password --insecure --force --ca /certs/ca.crt --ca-key /certs/ca.key --not-after=8760h" | Out-Null
    Assert-LastExit "Failed generating Linkerd mTLS certificates"

    # Export a container-reachable kubeconfig (kind control plane IP on kind Docker network).
    $kubePath = Join-Path $tmpDir "kubeconfig"
    $clusterName = (kubectl config current-context) -replace "^kind-",""
    kind get kubeconfig --name $clusterName --internal > $kubePath
    Assert-LastExit "Failed exporting internal kind kubeconfig"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($kubePath, (Get-Content $kubePath -Raw), $utf8NoBom)

    Write-Output "[...] Installing Linkerd CRDs and control plane via Helm"
    docker run --rm --network kind --entrypoint sh -v "${tmpDir}:/work" -e KUBECONFIG=/work/kubeconfig alpine/helm:3.17.2 -c `
        "helm repo add linkerd-edge https://helm.linkerd.io/edge >/dev/null && helm repo update >/dev/null && helm upgrade --install linkerd-crds linkerd-edge/linkerd-crds -n linkerd --create-namespace --wait && helm upgrade --install linkerd-control-plane linkerd-edge/linkerd-control-plane -n linkerd --set-file identityTrustAnchorsPEM=/work/ca.crt --set-file identity.issuer.tls.crtPEM=/work/issuer.crt --set-file identity.issuer.tls.keyPEM=/work/issuer.key --wait --timeout 5m"
    Assert-LastExit "Helm install of Linkerd failed"

    foreach ($dep in @("linkerd-identity", "linkerd-destination", "linkerd-proxy-injector")) {
        kubectl -n linkerd rollout status "deployment/$dep" --timeout=180s
        Assert-LastExit "Linkerd deployment $dep failed rollout"
    }

    Write-Output "[OK] Linkerd mTLS control plane ready"
}
finally {
    Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
}
