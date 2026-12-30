# PatchPilot

A Kubernetes project that finds vulnerable running images, ranks what matters, proposes a safer image through a pull request, and confirms the fix after deployment.

An image can pass its scan when it is built and become vulnerable later, while it is still running. PatchPilot closes that loop. A human still approves every merge.

## Results on the demo application

| | Before | After two pull requests |
|---|---|---|
| Total findings | 566 | 239 |
| P1 findings | 10 | **0** |
| Known exploited | 2 | **0** |

Figures depend on the scanner database at the time of the scan. A later run showed 241 findings, still with 0 P1. "0 P1" does not mean "no vulnerabilities".

![Grafana dashboard](docs/dashboard.png)

## How it works

```mermaid
flowchart LR
    dev[Push or weekly schedule] --> ci[GitHub Actions<br>test, build, SBOM, sign]
    ci --> ghcr[(GHCR)]
    ci --> propose[Compare with deployed image]
    propose -->|pull request if safer| gitops[(GitOps repo)]
    gitops -->|after human merge| argo[Argo CD]
    argo --> admission[Kyverno<br>signature check]
    admission --> app[Running app]
    app --> ctrl[PatchPilot controller<br>scan, rank, confirm]
    ctrl --> reports[VulnerabilityReport]
    ctrl --> prom[Prometheus and Grafana]
```

- **Pipeline:** tests the app, builds it, creates an SBOM with Syft, signs it keylessly with Cosign and pushes it to GHCR.
- **Proposal:** verifies the signature, scans the deployed and new images with Grype, and opens a pull request only if the new one has fewer P1 findings and no more known exploited ones.
- **Admission:** Kyverno refuses unsigned images and images from other registries.
- **Controller:** a Python (Kopf) controller scans running images, writes `VulnerabilityReport` resources and records which P1 findings disappeared after a replacement.

The pull request job runs in GitHub Actions, so the cluster never holds a GitHub write token. It compares images directly and is not triggered by the controller's reports.

## Prioritisation

| Priority | Rule |
|---|---|
| P1 | Known exploited (CISA KEV), or EPSS ≥ 0.5 with High or Critical severity, or Critical on an exposed app |
| P2 | Critical, or EPSS ≥ 0.1, or High on an exposed app |
| P3 | Everything else |

"Exposed" means reachable through an Ingress, NodePort or LoadBalancer service. Thresholds are choices made for this project.

## Run it

Requirements: Linux, Docker, k3d, kubectl, Helm, and about 8 GB of free RAM.

> **Warning:** the script deletes the k3d cluster named `patchpilot` before rebuilding it.

```bash
git clone https://github.com/Ezzoghlami/patchpilot.git
cd patchpilot
./scripts/e2e.sh
```

It takes about 20 minutes and checks that:

- Argo CD deploys the demo app from Git
- an unsigned image is refused
- a vulnerable image gets P1 findings
- replacing it reduces P1 and resolves the old P1 findings
- Prometheus collects the controller's metrics

Read the results and open the dashboard:

```bash
kubectl get vr
kubectl get secret -n monitoring monitoring-grafana -o jsonpath='{.data.admin-password}' | base64 -d; echo
kubectl port-forward -n monitoring svc/monitoring-grafana 3000:80
```

Then visit `http://localhost:3000/d/patchpilot`.

## Repository layout

| Path | Content |
|---|---|
| `demo-app/` | Small FastAPI application to scan and fix |
| `scanner/` | Controller, scanner, ranking, pull request script and tests |
| `deploy/` | CRD, RBAC, signature policy, monitoring |
| `scripts/` | Cluster creation and end-to-end test |
| `.github/workflows/ci.yml` | Pipeline |

Deployment manifests live in [patchpilot-gitops](https://github.com/Ezzoghlami/patchpilot-gitops).

## Using your own fork

Image names and the signing identity are hard-coded. Change them in `ci.yml`, `scanner/propose.py`, `deploy/signed-images-policy.yaml`, `scripts/e2e.sh` and the GitOps repository. Add a `GITOPS_TOKEN` secret: a fine-grained token limited to the GitOps repository, with Contents and Pull requests set to read and write.

## Limits

- Pull requests are opened for one application (the demo). The controller can be configured for several namespaces; only `default` is tested.
- Kyverno policies apply to the `default` namespace only. Ephemeral debug containers are not checked.
- The controller scans running containers, not init containers.
- The cluster runs a locally built controller image; the pipeline also publishes a signed one.
- The proposal ranks images as not exposed, so its P1 count can be lower than the controller's.
- The remediation time metric includes the time a pull request waits for review.

## Watching another namespace

```bash
kubectl create rolebinding patchpilot -n <name> --clusterrole=patchpilot-namespace --serviceaccount=patchpilot:patchpilot
kubectl set env -n patchpilot deploy/patchpilot WATCH_NAMESPACES=default,<name>
```

## Existing tools

This is a learning project, not a replacement for mature tools. [Trivy Operator](https://github.com/aquasecurity/trivy-operator) scans workloads in the cluster, [Renovate](https://github.com/renovatebot/renovate) opens dependency update pull requests, and [Dependency-Track](https://dependencytrack.org/) tracks vulnerabilities across SBOMs. PatchPilot's purpose is to build and understand the whole loop, from detection to verified fix.

## Next steps

- Open pull requests for several applications
- Run the signed controller image and enforce its signature

## Author

Mohamed Ezzoghlami, Cloud Computing engineering student at ESPRIT, Tunisia.
