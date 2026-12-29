#!/usr/bin/env bash
# Deletes the "patchpilot" cluster, rebuilds it and tests the whole chain.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/versions.env
IMAGE=ghcr.io/ezzoghlami/patchpilot-demo
OLD=$IMAGE@sha256:0ce6ad8271b7c10a98e3e282aac811fa26dc2322d9cdc199015cb1df92f6ac15
GITOPS=https://raw.githubusercontent.com/Ezzoghlami/patchpilot-gitops/main

step() { echo; echo "== $* (${SECONDS}s)"; }
ok() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; exit 1; }
wait_for() {
  local what=$1 end=$((SECONDS + 900)); shift
  until "$@" >/dev/null 2>&1; do
    ((SECONDS < end)) || fail "$what"
    sleep 10
  done
  ok "$what"
}
report() { echo "img-$(printf %s "$1" | sha256sum | cut -c1-12)"; }
field() { kubectl get vr "$(report "$1")" -o jsonpath="{.report.$2}"; }
scanned() { [ "$(field "$1" status)" = scanned ]; }
has_p1() { [ "$(field "$1" p1)" -gt 0 ]; }
replaced() { [ "$(field "$1" status)" = replaced ]; }
metrics() {
  kubectl exec -n patchpilot deploy/patchpilot -- python -c \
    'import urllib.request;print(urllib.request.urlopen("http://localhost:8000").read().decode())' |
    grep -E '^patchpilot_p1_findings [0-9]'
}

step "Fresh cluster"
k3d cluster delete patchpilot
./scripts/create-cluster.sh

step "Argo CD, Kyverno, monitoring"
kubectl create namespace argocd
kubectl apply -n argocd --server-side --force-conflicts \
  -f "https://raw.githubusercontent.com/argoproj/argo-cd/$ARGO_VERSION/manifests/install.yaml" >/dev/null
kubectl wait -n argocd --for=condition=Available deployment --all --timeout=600s
helm repo add kyverno https://kyverno.github.io/kyverno/
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm repo update >/dev/null
helm install kyverno kyverno/kyverno --version "$KYVERNO_CHART" -n kyverno --create-namespace --wait --timeout 10m >/dev/null
helm install monitoring prometheus-community/kube-prometheus-stack --version "$MONITORING_CHART" \
  -n monitoring --create-namespace --set alertmanager.enabled=false \
  --set prometheus.prometheusSpec.podMonitorSelectorNilUsesHelmValues=false --wait --timeout 15m >/dev/null

step "PatchPilot"
TAG=$(grep -o 'patchpilot:[0-9.]*' deploy/controller.yaml)
docker build -q -t "$TAG" scanner
k3d image import "$TAG" -c patchpilot
kubectl apply -f deploy/crd.yaml
kubectl wait --for=condition=established crd/vulnerabilityreports.patchpilot.io
kubectl apply -f deploy/controller.yaml -f deploy/monitoring.yaml -f deploy/signed-images-policy.yaml
kubectl rollout status -n patchpilot deployment/patchpilot --timeout=300s
sleep 30

step "Demo app from Git"
kubectl apply -f "$GITOPS/argocd/demo-app.yaml"
wait_for "demo deployed by Argo CD" kubectl rollout status deployment/demo --timeout=10s
NEW=$(kubectl get deployment demo -o jsonpath='{.spec.template.spec.containers[0].image}')

step "Unsigned image"
T=ttl.sh/patchpilot-unsigned-$RANDOM$RANDOM:1h
echo 'FROM busybox' | docker build -q -t "$T" -
docker push -q "$T"
if OUT=$(kubectl run unsigned --image="$T" 2>&1); then fail "unsigned image accepted"; fi
[[ $OUT == *"not signed by the PatchPilot pipeline"* ]] || fail "unexpected error: $OUT"
ok "unsigned image refused"

step "Vulnerable deploy to verified fix"
kubectl create deployment e2e --image="$OLD"
wait_for "current image scanned" scanned "$NEW"
wait_for "vulnerable image scanned" scanned "$OLD"
wait_for "vulnerable image has P1 findings" has_p1 "$OLD"
kubectl set image deployment/e2e "*=$NEW"
wait_for "old report marked replaced" replaced "$OLD"
echo "resolved: $(field "$OLD" resolvedP1)"
echo "still open: $(field "$OLD" openP1)"
wait_for "metrics exported" metrics

kubectl delete deployment e2e
kubectl get vr
echo; echo "ALL CHECKS PASSED in $((SECONDS / 60)) minutes"
