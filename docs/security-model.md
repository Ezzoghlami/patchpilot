# Security model

This document describes the security controls implemented in this repository and the boundaries that remain. It is not a formal security certification or a claim that every Kubernetes workload is protected.

## Assets to protect

- Integrity and provenance of container images deployed to the cluster.
- Kubernetes workloads and the namespaces in which they run.
- GitOps desired state and the review process for image updates.
- Vulnerability reports and monitoring data.
- GitHub credentials and workflow identity.

## Controls in the repository

### Image build and provenance

The CI workflow builds the demo image, generates an SBOM with Syft, signs the image with Cosign keyless signing, and publishes it to GHCR. The proposal script verifies the candidate image against the expected GitHub Actions workflow identity before evaluating it for promotion.

### Vulnerability-based promotion

The proposal script scans the current and candidate images with Grype. It refuses to propose an update when the candidate introduces new P1 findings, does not reduce the P1 count, or increases the number of known-exploited vulnerabilities. A passing comparison creates or updates a pull request in the GitOps repository; a human review and merge remains part of the intended control flow.

These criteria are project-defined. A lower P1 count does not prove that an image is vulnerability-free or safe in every deployment context.

### Admission policies

The Kyverno policies deny pods in the `default` namespace when images fail the configured signature identity check or do not come from the allowed GHCR namespace. The signed-image policy also includes init containers in its signature validation expression. The allowed-registry policy currently checks regular and init containers.

### Controller hardening and access

The controller deployment specifies a non-root user, RuntimeDefault seccomp profile, no privilege escalation, a read-only root filesystem, and drops all Linux capabilities. RBAC separates namespace-scoped workload/report access from cluster-wide discovery access. Namespace-scoped permissions are granted through RoleBindings.

## Known limitations and deployment caveats

- **Namespace scope:** both admission policies select only the `default` namespace. Do not describe them as cluster-wide enforcement.
- **Controller scope:** the controller defaults to watching `default`. Additional namespaces require both a RoleBinding to `patchpilot-namespace` in each target namespace and an update to `WATCH_NAMESPACES`. Validate this configuration in a test cluster before relying on it.
- **Debug containers:** ephemeral containers are not covered by the current admission policy rules.
- **Demo-specific automation:** the proposal workflow is hard-coded to one demo image and one file in the `patchpilot-gitops` repository.
- **Credentials:** the proposal script expects a GitHub token in `GITHUB_TOKEN`. Use a narrowly scoped credential, store it in the CI secret store, and never commit it to source control. The README's fork instructions also refer to a `GITOPS_TOKEN` secret; verify the workflow wiring when adapting the project.
- **Controller image:** the end-to-end script builds and imports a local controller image into k3d. The CI workflow also publishes a signed controller image, but the demo deployment does not currently enforce that controller image's signature.
- **Scanner data:** vulnerability results depend on the Grype database and scan time. Results can change between runs.
- **No guarantee of remediation:** PatchPilot proposes image changes; it does not independently prove application correctness, compatibility, or absence of vulnerabilities.

## Operational recommendations

1. Rotate any credential that may have been exposed and remove it from repository history where appropriate.
2. Use short-lived or fine-grained credentials with access limited to the required GitOps repository and operations.
3. Review every generated pull request and validate the candidate image in a staging environment before production promotion.
4. Scope RBAC and admission policies to the namespaces and workload types you actually intend to protect.
5. Test policy behavior for regular containers, init containers, and any additional workload patterns in your cluster.
6. Keep scanner databases and base images updated, and record the scan timestamp with reported results.
7. Treat a successful signature verification as provenance evidence, not as evidence that the image is vulnerability-free.
