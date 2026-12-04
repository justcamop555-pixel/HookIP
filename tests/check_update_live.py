"""POST-PUBLISH live update check - no download, no install.

Run after publishing a release:

    python tests/check_update_live.py --expect-tag v1.2.21 --from-version v1.2.20.150

It asks GitHub for the latest release, then prints the SAME custom rule
the app uses (_update_rule) so you can prove the published build will be
offered to the older installed exe. Exit 0 only when the tag matches and
the verdict is update/test/current as requested."""
import json
import os
import platform
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import app as appmod
from hookip import __version__


def main(argv):
    expect = ""
    from_ver = str(__version__)
    for i, a in enumerate(argv):
        if a == "--expect-tag" and i + 1 < len(argv):
            expect = argv[i + 1].strip()
        elif a.startswith("--expect-tag="):
            expect = a.split("=", 1)[1].strip()
        elif a == "--from-version" and i + 1 < len(argv):
            from_ver = argv[i + 1].strip()
        elif a.startswith("--from-version="):
            from_ver = a.split("=", 1)[1].strip()
    # Simulate the PREVIOUS installed build without rebuilding it: the rule
    # reads the module global, so point it at that version for this check.
    from_ver = from_ver.lstrip("vV")
    appmod.__version__ = from_ver
    url = (f"https://api.github.com/repos/{appmod.App.UPDATE_REPO}"
           "/releases/latest")
    try:
        req = urllib.request.Request(url, headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "HookIP-update-check"})
        with urllib.request.urlopen(req, timeout=20) as r:
            data = json.loads(r.read().decode("utf-8"))
    except Exception as exc: # noqa: BLE001 - diagnostic tool
        print(f"FAIL: latest release fetch failed: {type(exc).__name__}: {exc}")
        return 2
    tag = str(data.get("tag_name") or "").strip()
    pre = bool(data.get("prerelease"))
    asset = appmod._pick_update_asset(data.get("assets") or [],
                                      platform.machine())
    verdict = appmod.App._update_rule(tag, pre, manual=True,
                                      test_build=False)
    print(f"installed: v{from_ver}")
    print(f"source:    v{__version__}")
    print(f"latest:  {tag or '<none>'}  prerelease={pre}")
    print(f"verdict: {verdict}")
    print(f"asset:   {asset or '<no usable HookIP.exe>'}")
    if expect and tag != expect:
        print(f"FAIL: latest tag is {tag!r}, expected {expect!r}")
        return 1
    if verdict not in ("update", "test"):
        print("FAIL: the app would NOT offer this as an update "
              "(publish a NEWER tag than v" + __version__ + ")")
        return 1
    print("OK: the published tag makes v" + from_ver + " offer an update.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
