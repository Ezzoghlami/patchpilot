import logging
import os
import subprocess
import threading
import time
from datetime import datetime, timezone

import kopf
from kubernetes import client, config

import publish
import scan

NAMESPACE = os.getenv("WATCH_NAMESPACE", "default")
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


def save(entry):
    api = client.CustomObjectsApi()
    body = publish.build(entry)
    body["report"]["scannedAt"] = entry["scanned_at"]
    name = body["metadata"]["name"]
    args = (publish.GROUP, publish.VERSION, NAMESPACE, publish.PLURAL)
    try:
        api.create_namespaced_custom_object(*args, body)
    except client.ApiException as error:
        if error.status != 409:
            raise
        old = api.get_namespaced_custom_object(*args, name)
        body["metadata"]["resourceVersion"] = old["metadata"]["resourceVersion"]
        api.replace_namespaced_custom_object(*args, name, body)
    logging.info("Report %s saved (%s)", name, entry["status"])


def repository(ref):
    return ref.split("@")[0]


def retire(running, cache):
    api = client.CustomObjectsApi()
    args = (publish.GROUP, publish.VERSION, NAMESPACE, publish.PLURAL)
    for item in api.list_namespaced_custom_object(*args)["items"]:
        report = item["report"]
        old = report["image"]
        if old in running or report["status"] == "replaced":
            continue
        new = next((e for ref, (_, e) in cache.items()
                    if ref in running and repository(ref) == repository(old)
                    and e["status"] == "scanned"), None)
        if new is None:
            continue
        before = {f["id"] for f in report.get("topFindings", []) if f.get("priority") == "P1"}
        still = before & {f["id"] for f in new["findings"]}
        report.update(status="replaced", replacedBy=new["image"],
                      replacedAt=datetime.now(timezone.utc).isoformat(),
                      resolvedP1=sorted(before - still), openP1=sorted(still))
        api.replace_namespaced_custom_object(*args, item["metadata"]["name"], item)
        cache.pop(old, None)
        logging.info("%s replaced, resolved: %s, still open: %s", old, before - still, still)


def worker():
    cache = {}
    while True:
        wake.clear()
        try:
            public = scan.exposed_pods(NAMESPACE)
            running = scan.running_images(NAMESPACE)
            for ref, pods in running.items():
                pods = sorted(pods)
                at, entry = cache.get(ref, (0, None))
                stale = time.monotonic() - at > RESCAN_SECONDS
                if entry is None or entry["status"] == "error" or stale:
                    at, entry = time.monotonic(), scan_image(ref, pods)
                elif entry["pods"] == pods and entry.get("exposed") == bool(public & set(pods)):
                    continue
                entry["pods"] = pods
                entry["exposed"] = bool(public & set(pods))
                save(entry)
                cache[ref] = (at, entry)
            retire(running, cache)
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
    threading.Thread(target=worker, daemon=True).start()


@kopf.on.event("pods")
def pod_changed(**_):
    wake.set()
