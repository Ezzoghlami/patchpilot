# Operations guide

This guide describes the repository's local end-to-end demonstration. It is not a production deployment runbook.

## Prerequisites

The README lists Linux, Docker, k3d, kubectl, Helm, and approximately 8 GB of free RAM. The scripts also rely on common command-line utilities such as Bash, curl/download support, and tools installed or invoked by the workflow. Use a disposable Linux environment.

## Important destructive behavior

> **Do not run the end-to-end script against a cluster you need.** It begins by deleting the k3d cluster named `patchpilot`, then creates a fresh one. Back up anything important and confirm that the cluster name is not used by another project.

## Run the demonstration

```bash
git clone https://github.com/Ezzoghlami/patchpilot.git
cd patchpilot
./scripts/e2e.sh
```

The script installs Argo CD, Kyverno, and the kube-prometheus-stack; builds and imports the controller image; applies the CRD and controller manifests; deploys the demo application through Argo CD; and exercises admission and remediation scenarios.

The script checks that:
- Argo CD deploys the demo workload from Git.
- An unsigned image is rejected.
- An image with known vulnerabilities produces P1 findings.
- Replacing the vulnerable image marks the old report as replaced and records resolved P1 identifiers.
- Controller metrics are exposed and scraped by Prometheus.

The test for an image signed by another identity is conditional: it is skipped if the untrusted image package is not available publicly. The script's output is the source of truth for which checks actually ran.

## Inspect results

List VulnerabilityReports:

```bash
kubectl get vr
kubectl get vr -o yaml
```

Read the Grafana admin password and forward the service:

```bash
kubectl get secret -n monitoring monitoring-grafana -o jsonpath='{.data.admin-password}' | base64 -d; echo
kubectl port-forward -n monitoring svc/monitoring-grafana 3000:80
```

Open `http://localhost:3000/d/patchpilot` in a browser.

## Controller configuration

The deployment manifest currently sets:

| Variable | Default | Meaning |
|---|---:|---|
| `WATCH_NAMESPACES` | `default` | Comma-separated namespaces watched by the controller. |
| `RESCAN_SECONDS` | `21600` | Minimum age before a successful image scan is repeated. |

To watch another namespace, first grant the controller service account the namespace-scoped ClusterRole through a RoleBinding in that namespace, then update `WATCH_NAMESPACES`. Example:

```bash
kubectl create rolebinding patchpilot -n <namespace> \
  --clusterrole=patchpilot-namespace \
  --serviceaccount=patchpilot:patchpilot
kubectl set env -n patchpilot deploy/patchpilot WATCH_NAMESPACES=default,<namespace>
```

The admission policies remain limited to `default`; adding a namespace to the controller's watch list does not extend admission enforcement. Validate RBAC and policy behavior before using this configuration.

## Troubleshooting checklist

| Symptom | Checks |
|---|---|
| Controller pod is not ready | `kubectl get pods -n patchpilot`, `kubectl describe pod -n patchpilot <pod>`, and `kubectl logs -n patchpilot deploy/patchpilot`. |
| Scan report has status `error` | Check controller logs, registry reachability, image pull/registry permissions, and Grype database initialization. |
| No reports appear | Confirm the namespace is in `WATCH_NAMESPACES`, the RoleBinding exists, pods are running, and the CRD is established. |
| Admission rejects an image | Inspect the Kyverno policy report and verify registry path, signature, issuer, and workflow identity. |
| Dashboard has no metrics | Check the PodMonitor, Prometheus targets, controller metrics endpoint, and namespace/service labels. |
| Candidate PR is not created | Inspect CI job logs, token permissions, candidate signature verification, and the comparison output from Grype. |

## Cleanup

The E2E script deletes the test deployment it creates, but leaves the k3d cluster and installed components available for inspection. To remove the demo cluster after confirming it is the intended cluster:

```bash
k3d cluster delete patchpilot
```
