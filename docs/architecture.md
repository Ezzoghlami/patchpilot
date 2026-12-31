# Architecture

PatchPilot is a learning-oriented Kubernetes vulnerability-remediation pipeline. It connects image build provenance, vulnerability scanning, risk ranking, GitOps review, admission enforcement, and post-deployment verification.

## End-to-end flow

```mermaid
flowchart TD
    A[Git push or scheduled workflow] --> B[GitHub Actions]
    B --> C[Tests and container build]
    C --> D[Syft SBOM]
    D --> E[Cosign keyless signing]
    E --> F[GHCR]
    F --> G[Proposal job]
    G --> H[Verify signature and scan old/new images with Grype]
    H -->|Safer by project rules| I[GitOps pull request]
    I -->|Human review and merge| J[Argo CD]
    J --> K[Running Kubernetes workload]
    K --> L[PatchPilot Kopf controller]
    L --> M[Grype scan and risk ranking]
    M --> N[VulnerabilityReport CRD]
    L --> O[Prometheus metrics]
    O --> P[Grafana dashboard]
    K --> Q[Kyverno admission policies]
```

## Components and responsibilities

| Component | Responsibility |
|---|---|
| GitHub Actions | Test and build the demo image, generate an SBOM with Syft, sign the image with Cosign, and publish it to GHCR. |
| Proposal job (`scanner/propose.py`) | Verify the candidate image signature, compare it with the currently referenced image using Grype, and open or update a GitOps pull request when project safety criteria pass. |
| GitOps repository | Holds the demo workload manifest. Argo CD applies the reviewed desired state after a pull request is merged. |
| Kyverno | Applies admission policies for signed images and allowed registries. Current policy scope is the `default` namespace. |
| Kopf controller (`scanner/controller.py`) | Watches configured namespaces, discovers running images, scans images, publishes reports, detects replacements/removals, and exports metrics. |
| VulnerabilityReport CRD | Stores namespaced scan and remediation state using API group `patchpilot.io/v1alpha1`. |
| Prometheus and Grafana | Collect controller metrics and display current findings and remediation history. |

## Controller lifecycle

1. The controller discovers running container images in each configured namespace.
2. It scans a newly observed image, an image whose previous scan failed, or an image whose rescan interval has elapsed.
3. Grype JSON output is normalized into vulnerability records and ranked by the project's rules.
4. A namespaced `VulnerabilityReport` is created or updated for the image.
5. When an image disappears, the controller marks its report as removed. When a replacement image from the same repository is successfully scanned, it compares P1 vulnerability identifiers and records resolved and still-open identifiers.
6. Metrics are exported for the current running images and report history.

The controller's default rescan interval is six hours (`RESCAN_SECONDS=21600`). Its default watched namespace is `default` (`WATCH_NAMESPACES=default`).

## Risk ranking

The project uses three priority levels:

| Priority | Rule |
|---|---|
| P1 | CISA KEV known-exploited; or EPSS at least 0.5 with High/Critical severity; or Critical severity on an exposed application. |
| P2 | Critical severity; or EPSS at least 0.1; or High severity on an exposed application. |
| P3 | All remaining findings. |

An application is considered exposed when a pod is selected by a service routed by an Ingress, or by a NodePort/LoadBalancer service. These are project-specific prioritization choices, not a universal security standard.

## Trust boundaries

- GitHub Actions holds the pipeline identity used for keyless image signing.
- The cluster verifies image signatures at admission through Kyverno.
- The controller requires Kubernetes API permissions in each watched namespace and registry access to scan images.
- GitOps changes are proposed as pull requests; the project expects a human to review and merge them.
- The GitOps repository and the cluster are separate operational trust domains.

See [Security model](security-model.md) for assumptions and limitations.
