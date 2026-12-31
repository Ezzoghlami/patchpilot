# Contributing

Thanks for taking an interest in PatchPilot. The project is a learning-oriented Kubernetes security automation demo, and contributions should keep its behavior, security boundaries, and limitations clear.

## Before opening a change

1. Open an issue for significant behavior changes or design proposals.
2. Keep pull requests focused and explain the problem they solve.
3. Do not commit credentials, kubeconfigs, registry secrets, generated findings, or local environment files.
4. Update documentation when a change affects installation, permissions, security policy scope, metrics, or the demo flow.
5. Avoid describing a control as cluster-wide unless its selectors and RBAC actually cover the intended namespaces and resources.

## Validation

For Python changes, run the relevant tests:

```bash
python -m pytest scanner
python -m pytest demo-app
```

For the full demonstration, follow [the operations guide](docs/operations.md). It deletes and recreates the k3d cluster named `patchpilot`; use only a disposable environment.

For Kubernetes manifest changes, validate YAML and Kubernetes/Kyverno schemas with tooling appropriate to the versions used by the project, then test admission behavior in a disposable cluster. A successful YAML parse alone does not prove that a policy behaves as intended.

## Pull request expectations

A useful pull request description includes:
- Context and motivation.
- Summary of changes.
- Security or compatibility impact.
- Commands and tests actually run, with results.
- Screenshots or logs when they materially help reviewers.

Do not claim tests passed unless they were run. Keep secrets out of logs and screenshots.
