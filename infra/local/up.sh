#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLUSTER_NAME="k8s-mcp-gateway-dev"
REGISTRY_NAME="k8s-mcp-registry"
REGISTRY_PORT=5001
MINIO_NAME="k8s-mcp-minio"
MINIO_IMAGE="cgr.dev/chainguard/minio:latest"
MC_IMAGE="cgr.dev/chainguard/minio-client:latest"
CALICO_MANIFEST="https://raw.githubusercontent.com/projectcalico/calico/v3.29.3/manifests/calico.yaml"

ensure_container() {
  local name="$1"
  shift
  local state
  state="$(docker ps -a --filter "name=^/${name}$" --format '{{.State}}')"
  if [[ "${state}" == "running" ]]; then
    echo "[OK] Container ${name} already running"
    return
  fi
  if [[ -n "${state}" ]]; then
    docker start "${name}" >/dev/null
    echo "[OK] Started existing container ${name}"
    return
  fi
  "$@" >/dev/null
  echo "[OK] Created container ${name}"
}

ensure_container "${REGISTRY_NAME}" \
  docker run -d --restart=always -p "127.0.0.1:${REGISTRY_PORT}:5000" --name "${REGISTRY_NAME}" registry:2

ensure_container "${MINIO_NAME}" \
  docker run -d --restart=always -p 127.0.0.1:9000:9000 -p 127.0.0.1:9001:9001 \
    -e MINIO_ROOT_USER=minioadmin -e MINIO_ROOT_PASSWORD=minioadmin \
    --name "${MINIO_NAME}" "${MINIO_IMAGE}" server /data --console-address ":9001"

if ! kind get clusters | grep -qx "${CLUSTER_NAME}"; then
  echo "[...] Creating kind cluster ${CLUSTER_NAME}"
  kind create cluster --config "${SCRIPT_DIR}/kind-config.yaml"
else
  echo "[OK] kind cluster ${CLUSTER_NAME} already exists"
fi

if [[ "$(docker inspect -f '{{json .NetworkSettings.Networks.kind}}' "${REGISTRY_NAME}")" == "null" ]]; then
  docker network connect kind "${REGISTRY_NAME}"
fi

for node in $(kind get nodes --name "${CLUSTER_NAME}"); do
  docker exec "${node}" mkdir -p "/etc/containerd/certs.d/localhost:${REGISTRY_PORT}"
  printf '[host."http://%s:5000"]\n' "${REGISTRY_NAME}" \
    | docker exec -i "${node}" sh -c "cat > /etc/containerd/certs.d/localhost:${REGISTRY_PORT}/hosts.toml"
done

cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: v1
kind: ConfigMap
metadata:
  name: local-registry-hosting
  namespace: kube-public
data:
  localRegistryHosting.v1: |
    host: "localhost:${REGISTRY_PORT}"
    help: "https://kind.sigs.k8s.io/docs/user/local-registry/"
EOF

echo "[...] Installing Calico CNI"
kubectl apply -f "${CALICO_MANIFEST}" >/dev/null
kubectl -n kube-system rollout status daemonset/calico-node --timeout=180s
kubectl -n kube-system rollout status deployment/coredns --timeout=120s

for _ in $(seq 1 20); do
  if curl -sf http://127.0.0.1:9000/minio/health/live >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

docker run --rm --network "container:${MINIO_NAME}" \
  -e "MC_HOST_local=http://minioadmin:minioadmin@127.0.0.1:9000" \
  "${MC_IMAGE}" mb --ignore-existing local/k8s-mcp-gateway-tfstate >/dev/null

echo "[OK] Local platform ready: kind (${CLUSTER_NAME} + Calico), registry (localhost:${REGISTRY_PORT}), MinIO (localhost:9000)"
