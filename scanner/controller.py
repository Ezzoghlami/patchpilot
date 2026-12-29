import logging
import os
import subprocess
import threading
import time
from datetime import datetime, timezone

import kopf
from kubernetes import client, config
from prometheus_client import Gauge, start_http_server

import publish
import risk
import scan

NAMESPACES = [n.strip() for n in os.getenv("WATCH_NAMESPACES", "default").split(",") if n.strip()]
RESCAN_SECONDS = int(os.getenv("RESCAN_SECONDS", "21600"))
wake = threading.Event()


def scan_image(ref, pods):
    entry = {"image": ref, "pods": pods}
    try:
        entry["findings"] = scan.parse(scan.scan(ref))
        entry["status"] = "scanned"
    except (subprocess.SubprocessError, ValueError) as error:
        entry["status"] = "error"
        logging.error("Scan failed for %s: %s", ref, error)
    entry["scanned_at"] = datetime.now(timezone.utc).isoformat()
    return entry


def save(entry, namespace):
    api = client.CustomObjectsApi()
    body = publish.build(entry)
    body["report"]["scannedAt"] = entry["scanned_at"]
    body["report"]["firstSeenAt"] = entry["scanned_at"]
    name = body["metadata"]["name"]
    args = (publish.GROUP, publish.VERSION, namespace, publish.PLURAL)
    try:
        api.create_namespaced_custom_object(*args, body)
    except client.ApiException as error:
        if error.status != 409:
            raise
        old = api.get_namespaced_custom_object(*args, name)
        body["metadata"]["resourceVersion"] = old["metadata"]["resourceVersion"]
        # an image deployed again starts a new remediation period
        if old["report"].get("status") not in ("replaced", "removed"):
            body["report"]["firstSeenAt"] = old["report"].get(
                "firstSeenAt", old["metadata"]["creationTimestamp"])
        api.replace_namespaced_custom_object(*args, name, body)
    logging.info("Report %s/%s saved (%s)", namespace, name, entry["status"])


def repository(ref):
    return ref.split("@")[0]


def p1_ids(report):
    if "p1Ids" in report:
        return set(report["p1Ids"])
    return {f["id"] for f in report.get("topFindings", []) if f.get("priority") == "P1"}


def retire(namespace, running, cache):
    api = client.CustomObjectsApi()
    args = (publish.GROUP, publish.VERSION, namespace, publish.PLURAL)
    for item in api.list_namespaced_custom_object(*args)["items"]:
        report = item["report"]
        old = report["image"]
        if old in running or report["status"] in ("replaced", "removed"):
            continue
        same = [ref for ref in running if repository(ref) == repository(old)]
        new = next((cache[ref][1] for ref in same
                    if ref in cache and cache[ref][1]["status"] == "scanned"), None)
        now = datetime.now(timezone.utc).isoformat()
        if not same:
            report.update(status="removed", removedAt=now)
        elif new is None or report["status"] != "scanned":
            continue  # wait for a successful scan before claiming anything
        else:
            before = p1_ids(report)
            after = {f["id"] for f in risk.rank(new["findings"], new.get("exposed", False))
                     if f["priority"] == "P1"}
            report.update(status="replaced", replacedBy=new["image"], replacedAt=now,
                          resolvedP1=sorted(before - after), openP1=sorted(before & after))
        api.replace_namespaced_custom_object(*args, item["metadata"]["name"], item)
        cache.pop(old, None)
        logging.info("%s/%s is now %s", namespace, old, report["status"])


TOTAL = Gauge("patchpilot_findings", "Findings on running images")
P1 = Gauge("patchpilot_p1_findings", "P1 findings on running images")
EXPLOITED = Gauge("patchpilot_exploited_vulnerabilities", "Known exploited, per image")
ERRORS = Gauge("patchpilot_scan_errors", "Running images whose scan failed")
DETECTION = Gauge("patchpilot_detection_seconds", "From noticing a new image to its report")
REMEDIATION = Gauge("patchpilot_remediation_seconds", "From first seen to replacement", ["namespace", "report"])
for gauge in (TOTAL, P1, EXPLOITED, ERRORS, DETECTION):
    gauge.set(float("nan"))


FIXABLE = Gauge("patchpilot_fixable_findings", "Fixable findings on running images")
FIXABLE.set(float("nan"))
IMAGE_P1 = Gauge("patchpilot_image_p1", "P1 findings per image", ["namespace", "report", "status"])


def export(running):
    """running: {namespace: images currently running there}"""
    api = client.CustomObjectsApi()
    live = []
    IMAGE_P1.clear()
    REMEDIATION.clear()
    for namespace, images in running.items():
        items = api.list_namespaced_custom_object(
            publish.GROUP, publish.VERSION, namespace, publish.PLURAL)["items"]
        for item in items:
            r, name = item["report"], item["metadata"]["name"]
            if r["image"] in images:
                live.append(r)
            if "p1" in r and r["status"] != "removed":
                IMAGE_P1.labels(namespace, name, r["status"]).set(r["p1"])
            if r.get("replacedAt"):
                start = r.get("firstSeenAt", item["metadata"]["creationTimestamp"])
                seconds = (datetime.fromisoformat(r["replacedAt"].replace("Z", "+00:00"))
                           - datetime.fromisoformat(start.replace("Z", "+00:00")))
                REMEDIATION.labels(namespace, name).set(seconds.total_seconds())
    errors = sum(r["status"] == "error" for r in live)
    ERRORS.set(errors)
    for gauge, key in ((TOTAL, "total"), (P1, "p1"), (EXPLOITED, "exploited"), (FIXABLE, "fixable")):
        # unknown is not zero
        gauge.set(float("nan") if errors or not live else sum(r.get(key, 0) for r in live))


def cycle(namespace, cache):
    public = scan.exposed_pods(namespace)
    running = scan.running_images(namespace)
    for ref, pods in running.items():
        pods = sorted(pods)
        at, entry = cache.get(ref, (0, None))
        stale = time.monotonic() - at > RESCAN_SECONDS
        if entry is None or entry["status"] == "error" or stale:
            new = entry is None
            at, entry = time.monotonic(), scan_image(ref, pods)
            if new:
                DETECTION.set(time.monotonic() - at)
        elif entry["pods"] == pods and entry.get("exposed") == bool(public & set(pods)):
            continue
        entry["pods"] = pods
        entry["exposed"] = bool(public & set(pods))
        save(entry, namespace)
        cache[ref] = (at, entry)
    retire(namespace, running, cache)
    return set(running)


def worker():
    caches = {namespace: {} for namespace in NAMESPACES}
    while True:
        wake.clear()
        try:
            export({n: cycle(n, caches[n]) for n in NAMESPACES})
        except Exception:
            logging.exception("Cycle failed, will retry")
        wake.wait(60)


@kopf.on.startup()
def start(settings, **_):
    settings.posting.enabled = False
    if os.getenv("KUBERNETES_SERVICE_HOST"):
        config.load_incluster_config()
    else:
        config.load_kube_config()
    start_http_server(8000)
    threading.Thread(target=worker, daemon=True).start()


@kopf.on.event("pods")
def pod_changed(**_):
    wake.set()
