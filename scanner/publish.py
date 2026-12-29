import hashlib
import json
from datetime import datetime, timezone

from kubernetes import client, config

import risk

GROUP, VERSION, PLURAL = "patchpilot.io", "v1alpha1", "vulnerabilityreports"


def build(entry):
    name = "img-" + hashlib.sha256(entry["image"].encode()).hexdigest()[:12]
    report = {
        "image": entry["image"],
        "pods": entry["pods"],
        "status": entry["status"],
        "scannedAt": datetime.now(timezone.utc).isoformat(),
    }
    if entry["status"] == "scanned":
        report["exposed"] = entry.get("exposed", False)
        findings = risk.rank(entry["findings"], report["exposed"])
        report["p1"] = sum(1 for f in findings if f["priority"] == "P1")
        report["total"] = len(findings)
        report["fixable"] = sum(1 for f in findings if f["fixed_in"])
        report["exploited"] = len({f["id"] for f in findings if f["known_exploited"]})
        report["topFindings"] = findings[:20]
        # every P1 id, so that before/after comparison is never truncated
        report["p1Ids"] = sorted({f["id"] for f in findings if f["priority"] == "P1"})
    return {
        "apiVersion": f"{GROUP}/{VERSION}",
        "kind": "VulnerabilityReport",
        "metadata": {"name": name},
        "report": report,
    }


def main():
    config.load_kube_config()
    api = client.CustomObjectsApi()
    with open("findings.json") as file:
        entries = json.load(file)
    for entry in entries:
        body = build(entry)
        name = body["metadata"]["name"]
        args = (GROUP, VERSION, "default", PLURAL)
        try:
            api.create_namespaced_custom_object(*args, body)
        except client.ApiException as error:
            if error.status != 409:
                raise
            old = api.get_namespaced_custom_object(*args, name)
            body["metadata"]["resourceVersion"] = old["metadata"]["resourceVersion"]
            api.replace_namespaced_custom_object(*args, name, body)
        print(f"Published {name}")


if __name__ == "__main__":
    main()
