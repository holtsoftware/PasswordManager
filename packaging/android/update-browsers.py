#!/usr/bin/env python3
"""Updates the browsers whose word for the current website is trusted, from the list that Google publishes for this.
A browser in it can ask for any website's passkeys, so only well-known ones are taken, and no test builds.
Usage: update-browsers.py <downloaded apps.json>, from https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json"""
import json
import pathlib
import sys

WANTED = {
    "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary",
    "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix", "org.mozilla.focus", "org.mozilla.klar",
    "com.microsoft.emmx", "com.microsoft.emmx.beta", "com.microsoft.emmx.dev", "com.microsoft.emmx.canary",
    "com.brave.browser", "com.brave.browser_beta", "com.brave.browser_nightly",
    "com.vivaldi.browser", "com.opera.browser", "com.duckduckgo.mobile.android",
    "com.sec.android.app.sbrowser", "app.vanadium.browser",
}
apps = []
for app in json.load(open(sys.argv[1]))["apps"]:
    info = app["info"]
    prints = [s["cert_fingerprint_sha256"] for s in info["signatures"] if s["build"] == "release"]
    if app["type"] == "android" and info["package_name"] in WANTED and prints:
        apps.append({"type": "android", "info": {"package_name": info["package_name"],
                     "signatures": [{"build": "release", "cert_fingerprint_sha256": p} for p in prints]}})
missing = WANTED - {a["info"]["package_name"] for a in apps}
if missing:
    sys.exit(f"Not in the list anymore: {sorted(missing)}")
out = pathlib.Path(__file__).parents[2] / "app/android/res/raw/trusted_browsers.json"
out.write_text(json.dumps({"apps": sorted(apps, key=lambda a: a["info"]["package_name"])}, indent=1) + "\n")
print(f"{len(apps)} browsers")
