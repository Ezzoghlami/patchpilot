import base64
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import risk
import scan

IMAGE = "ghcr.io/ezzoghlami/patchpilot-demo"
REPO = "Ezzoghlami/patchpilot-gitops"
FILE = "apps/demo/demo.yaml"
WORKFLOW = "https://github.com/Ezzoghlami/patchpilot/.github/workflows/ci.yml@refs/heads/main"


def github(method, path, body=None):
    request = urllib.request.Request(
        f"https://api.github.com/repos/{REPO}/{path}",
        data=json.dumps(body).encode() if body else None,
        method=method,
        headers={"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
                 "Accept": "application/vnd.github+json"},
    )
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            limited = error.code == 429 or (error.code == 403 and (
                error.headers.get("retry-after")
                or error.headers.get("x-ratelimit-remaining") == "0"))
            if not limited or attempt == 2:
                raise
            time.sleep(min(int(error.headers.get("retry-after") or 60), 120))


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def summary(ref):
    found = risk.rank(scan.parse(scan.scan(ref)))
    return {"total": len(found),
            "P1": sum(f["priority"] == "P1" for f in found),
            "exploited": len({f["id"] for f in found if f["known_exploited"]})}


def main():
    digest = run("docker", "buildx", "imagetools", "inspect", f"{IMAGE}:{sys.argv[1]}",
                 "--format", "{{.Manifest.Digest}}")
    new = f"{IMAGE}@{digest}"
    run("cosign", "verify", new, "--certificate-identity", WORKFLOW,
        "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com")

    current = github("GET", f"contents/{FILE}?ref=main")
    text = base64.b64decode(current["content"]).decode()
    old = re.search(rf"{IMAGE}@sha256:[0-9a-f]{{64}}", text).group(0)
    if old == new:
        return print("This image is already deployed")

    branch = f"patchpilot/{digest[7:19]}"
    query = urllib.parse.urlencode({"head": f"Ezzoghlami:{branch}", "state": "open"})
    if github("GET", f"pulls?{query}"):
        return print("A pull request is already open for this image")

    before, after = summary(old), summary(new)
    print("before", before, "\nafter ", after)
    if after["P1"] >= before["P1"] or after["exploited"] > before["exploited"]:
        return print("The new image is not safer, no pull request")

    main_sha = github("GET", "git/ref/heads/main")["object"]["sha"]
    try:
        github("POST", "git/refs", {"ref": f"refs/heads/{branch}", "sha": main_sha})
    except urllib.error.HTTPError as error:
        if error.code != 422:  # 422: the branch already exists
            raise
    on_branch = github("GET", f"contents/{FILE}?ref={branch}")
    wanted = text.replace(old, new)
    if base64.b64decode(on_branch["content"]).decode() != wanted:
        github("PUT", f"contents/{FILE}", {
            "message": "Update demo image to a safer build",
            "content": base64.b64encode(wanted.encode()).decode(),
            "sha": on_branch["sha"],
            "branch": branch,
        })
    rows = "\n".join(f"| {k} | {before[k]} | {after[k]} |" for k in before)
    pr = github("POST", "pulls", {
        "title": "PatchPilot: safer demo image",
        "head": branch,
        "base": "main",
        "body": f"Signature verified.\n\n| | Before | After |\n|---|---|---|\n{rows}\n\nNew image: `{new}`",
    })
    print(pr["html_url"])


if __name__ == "__main__":
    main()
