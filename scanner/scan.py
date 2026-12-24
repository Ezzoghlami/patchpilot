import json
import subprocess
import sys

from kubernetes import client, config


def running_images(namespace):
    config.load_kube_config()
    images = {}
    for pod in client.CoreV1Api().list_namespaced_pod(namespace).items:
        for status in pod.status.container_statuses or []:
            if status.state.running:
                ref = status.image_id if "@" in status.image_id else status.image
                images.setdefault(ref, []).append(pod.metadata.name)
    return images


def scan(ref):
    result = subprocess.run(
        ["grype", f"registry:{ref}", "--platform", "linux/amd64", "-o", "json", "-q"],
        capture_output=True, text=True, check=True, timeout=600,
    )
    return json.loads(result.stdout)


def parse(report):
    findings = []
    for match in report["matches"]:
        vuln, package = match["vulnerability"], match["artifact"]
        findings.append({
            "id": vuln["id"],
            "severity": vuln["severity"],
            "package": package["name"],
            "installed": package["version"],
            "fixed_in": vuln.get("fix", {}).get("versions", []),
            "known_exploited": bool(vuln.get("knownExploited")),
            "epss": max((e["epss"] for e in vuln.get("epss", [])), default=0),
        })
    return findings


def main():
    namespace = sys.argv[1] if len(sys.argv) > 1 else "default"
    results, failed = [], False
    for ref, pods in running_images(namespace).items():
        print(f"Scanning {ref}")
        entry = {"image": ref, "pods": pods}
        try:
            entry["findings"] = parse(scan(ref))
            entry["status"] = "scanned"
            fixable = sum(1 for f in entry["findings"] if f["fixed_in"])
            print(f"  {len(entry['findings'])} findings, {fixable} fixable")
        except (subprocess.SubprocessError, json.JSONDecodeError) as error:
            entry["status"] = "error"
            entry["error"] = getattr(error, "stderr", None) or str(error)
            failed = True
            print("  SCAN FAILED", file=sys.stderr)
        results.append(entry)
    with open("findings.json", "w") as file:
        json.dump(results, file, indent=2)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
