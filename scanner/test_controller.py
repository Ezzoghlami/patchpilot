import pytest

import controller
import publish

IMAGE = "ghcr.io/x/app@sha256:"


class FakeApi:
    def __init__(self):
        self.items = {}

    def create_namespaced_custom_object(self, group, version, namespace, plural, body):
        key = (namespace, body["metadata"]["name"])
        if key in self.items:
            raise controller.client.ApiException(status=409)
        body["metadata"].update(resourceVersion="1", creationTimestamp="2026-01-01T00:00:00Z")
        self.items[key] = body

    def get_namespaced_custom_object(self, group, version, namespace, plural, name):
        return self.items[(namespace, name)]

    def replace_namespaced_custom_object(self, group, version, namespace, plural, name, body):
        body["metadata"].setdefault("creationTimestamp", "2026-01-01T00:00:00Z")
        self.items[(namespace, name)] = body

    def list_namespaced_custom_object(self, group, version, namespace, plural):
        return {"items": [v for (n, _), v in self.items.items() if n == namespace]}


@pytest.fixture
def api(monkeypatch):
    fake = FakeApi()
    monkeypatch.setattr(controller.client, "CustomObjectsApi", lambda: fake)
    return fake


def entry(tag, ids, at="2026-12-01T10:00:00+00:00"):
    findings = [{"id": i, "severity": "High", "epss": 0.9, "known_exploited": False,
                 "fixed_in": ["2"]} for i in ids]
    return {"image": IMAGE + tag, "pods": ["p"], "status": "scanned",
            "findings": findings, "scanned_at": at}


def reports(api):
    return {v["report"]["image"][-1]: v["report"] for v in api.items.values()}


def test_comparison_is_not_truncated_to_20(api):
    old, new = entry("a", [f"C{i}" for i in range(30)]), entry("b", ["C29"])
    for e in (old, new):
        controller.save(e, "default")
    controller.retire("default", {new["image"]: ["p"]}, {new["image"]: (0, new)})
    assert len(reports(api)["a"]["resolvedP1"]) == 29
    assert reports(api)["a"]["openP1"] == ["C29"]


def test_removed_image_is_marked(api):
    controller.save(entry("a", ["C1"]), "shop")
    controller.retire("shop", {}, {})
    assert reports(api)["a"]["status"] == "removed"


def test_no_claim_before_the_new_image_is_scanned(api):
    controller.save(entry("a", ["C1"]), "default")
    controller.retire("default", {IMAGE + "b": ["p"]}, {})
    assert reports(api)["a"]["status"] == "scanned"


def test_first_seen_survives_rescans_but_not_redeployment(api):
    controller.save(entry("a", [], "2026-12-01T10:00:00+00:00"), "default")
    controller.save(entry("a", [], "2026-12-02T10:00:00+00:00"), "default")
    assert reports(api)["a"]["firstSeenAt"].startswith("2026-12-01")
    controller.retire("default", {}, {})
    controller.save(entry("a", [], "2026-12-03T10:00:00+00:00"), "default")
    assert reports(api)["a"]["firstSeenAt"].startswith("2026-12-03")


def test_export_covers_every_namespace(api):
    controller.save(entry("a", ["C1"]), "default")
    controller.save(entry("b", ["C2", "C3"]), "shop")
    controller.export({"default": {IMAGE + "a"}, "shop": {IMAGE + "b"}})
    assert controller.P1._value.get() == 3
