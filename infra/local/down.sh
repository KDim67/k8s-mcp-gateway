#!/usr/bin/env bash
set -euo pipefail

echo "[...] Deleting kind cluster k8s-mcp-gateway-dev"
kind delete cluster --name k8s-mcp-gateway-dev || true

for name in k8s-mcp-registry k8s-mcp-minio; do
  docker rm -f "${name}" >/dev/null 2>&1 || true
done

echo "[OK] Local platform torn down"
