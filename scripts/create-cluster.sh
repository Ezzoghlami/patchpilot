#!/usr/bin/env bash
set -euo pipefail
k3d cluster create patchpilot --agents 2 --image rancher/k3s:v1.35.5-k3s1
kubectl wait --for=condition=Ready nodes --all --timeout=180s
