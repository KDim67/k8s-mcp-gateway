#!/usr/bin/env bash
set -euo pipefail

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "[...] Generating Linkerd mTLS trust anchor and issuer certificates"
docker run --rm -v "${TMP_DIR}:/certs" --user 0 smallstep/step-cli:0.28.6 sh -c \
  "step certificate create root.linkerd.cluster.local /certs/ca.crt /certs/ca.key --profile root-ca --no-password --insecure --force --not-after=87600h && step certificate create identity.linkerd.cluster.local /certs/issuer.crt /certs/issuer.key --profile intermediate-ca --no-password --insecure --force --ca /certs/ca.crt --ca-key /certs/ca.key --not-after=8760h" >/dev/null

CLUSTER_NAME="$(kubectl config current-context | sed 's/^kind-//')"
kind get kubeconfig --name "${CLUSTER_NAME}" --internal > "${TMP_DIR}/kubeconfig"

echo "[...] Installing Linkerd CRDs and control plane via Helm"
docker run --rm --network kind --entrypoint sh -v "${TMP_DIR}:/work" -e KUBECONFIG=/work/kubeconfig alpine/helm:3.17.2 -c \
  "helm repo add linkerd-edge https://helm.linkerd.io/edge >/dev/null && helm repo update >/dev/null && helm upgrade --install linkerd-crds linkerd-edge/linkerd-crds -n linkerd --create-namespace --wait && helm upgrade --install linkerd-control-plane linkerd-edge/linkerd-control-plane -n linkerd --set-file identityTrustAnchorsPEM=/work/ca.crt --set-file identity.issuer.tls.crtPEM=/work/issuer.crt --set-file identity.issuer.tls.keyPEM=/work/issuer.key --wait --timeout 5m"

for dep in linkerd-identity linkerd-destination linkerd-proxy-injector; do
  kubectl -n linkerd rollout status "deployment/${dep}" --timeout=180s
done

echo "[OK] Linkerd mTLS control plane ready"
