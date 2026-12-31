"""POST-PUBLISH live update check - no download, no install.

Run after publishing a release:

    python tests/check_update_live.py --expect-tag v1.3.4 --from-version v1.3.3

It asks GitHub for the latest release, then prints the SAME custom rule
the app uses (_update_rule) and the SAME asset/checksum pairing the app
uses (_pick_update_pair) so you can prove the published build will be
offered to the older installed exe AND that the one-click download has a
runnable exe plus its published .sha256 asset. Both published assets are
probed and the checksum asset must contain a valid 64-hex digest.

Exit 0 only when the tag matches (when --expect-tag is given and equals
the local published __version__), the verdict is update, AND a runnable
HookIP.exe with a published matching .sha256 asset is actually reachable.
A verdict of current/ahead (the named version was not newer than the live
tag, which rule 13 allows) exits 1 with a note: the release is valid but
it does NOT prove the upgrade path - the next numbered release does."""
import json
import os
import platform
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import app as appmod
from hookip import __version__, updatecheck


def _probe_asset(url):
    """Verify a published release asset URL is actually reachable."""
    if not url or not appmod._trusted_update_url(url):
        return False
    headers = {"User-Agent": "HookIP-update-check",
               "Cache-Control": "no-cache", "Pragma": "no-cache"}
    for method in ("HEAD", "GET"):
        req = urllib.request.Request(url, method=method, headers=headers)
        if method == "GET":
            req.add_header("Range", "bytes=0-0")
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                code = int(getattr(resp, "status", 200) or 200)
                if 200 <= code < 300:
                    return True
        except urllib.error.HTTPError:
            if method == "HEAD":
                continue
            return False
        except Exception: # noqa: BLE001 - diagnostic tool
            if method == "HEAD":
                continue
            return False
    return False


def _fetch_sha_digest(url):
    """Fetch a small .sha256 asset and return its valid 64-hex digest."""
    if not url or not appmod._trusted_update_url(url):
        return None
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "HookIP-update-check",
            "Cache-Control": "no-cache", "Pragma": "no-cache"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read(4096)
        text = (raw.decode("utf-8", "replace")
                if isinstance(raw, (bytes, bytearray)) else str(raw))
        return appmod._parse_sha_file(text)
    except Exception: # noqa: BLE001 - diagnostic tool
        return None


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
    source_ver = str(__version__)
    appmod.__version__ = from_ver
    native = None
    try:
        native = updatecheck.native_check(
            appmod.App.UPDATE_REPO, True, platform.machine(),
            from_ver, False, 20000)
    except Exception: # noqa: BLE001 - fall back to the Python fetch
        native = None
    engine = "rust"
    if (isinstance(native, dict) and native.get("ok") is True
            and not native.get("fallback_python")
            and isinstance(native.get("latest"), str)
            and native.get("latest") is not None):
        tag = str(native.get("latest") or "").strip()
        pre = bool(native.get("prerelease"))
        asset = native.get("asset")
        sha_asset = native.get("sha_asset")
    else:
        engine = "python"
        repo = appmod.App.UPDATE_REPO
        url = f"https://api.github.com/repos/{repo}/releases/latest"
        tag = ""
        pre = False
        asset = None
        sha_asset = None
        api_error = ""
        try:
            req = urllib.request.Request(url, headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "HookIP-update-check"})
            with urllib.request.urlopen(req, timeout=20) as r:
                data = json.loads(r.read().decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("latest release answer is not a JSON object")
            tag = str(data.get("tag_name") or "").strip()
            pre = bool(data.get("prerelease"))
            asset, sha_asset = appmod._pick_update_pair(
                data.get("assets") or [], platform.machine())
        except Exception as exc: # noqa: BLE001 - diagnostic tool
            api_error = f"{type(exc).__name__}: {exc}"
        if not tag and api_error:
            # SAME FALLBACK ORDER AS THE APP'S PYTHON WORKER: an API 403
            # (60 req/h unauthenticated limit) or API filtering must not
            # fail the diagnostic when github.com's releases/latest
            # redirect (different infrastructure, no API limit) can still
            # name the tag. Relays are the last resort.
            try:
                req = urllib.request.Request(
                    f"https://github.com/{repo}/releases/latest",
                    headers={"User-Agent": "HookIP-update-check"})
                with urllib.request.urlopen(req, timeout=20) as r:
                    final = r.geturl()
                if "/tag/" in final:
                    tag = appmod._tag_from_latest_url(final) or ""
            except Exception: # noqa: BLE001 - diagnostic tool
                tag = ""
            if not tag:
                def _get(u):
                    req3 = urllib.request.Request(
                        u, headers={"User-Agent": "HookIP-update-check"})
                    with urllib.request.urlopen(req3, timeout=8) as r3:
                        return r3.read(2 * 1024 * 1024).decode(
                            "utf-8", "replace")
                try:
                    tag = appmod._mirror_latest_tag(repo, _get) or ""
                except Exception: # noqa: BLE001 - diagnostic tool
                    tag = ""
            if tag:
                pre = "-" in tag
                base = (f"https://github.com/{repo}/releases/download/"
                        f"{appmod._quote_tag_for_url(tag)}")
                asset = f"{base}/HookIP.exe"
                sha_asset = f"{base}/HookIP.exe.sha256"
                print(f"note: GitHub API unavailable ({api_error}); "
                      "resolved through the github.com redirect fallback.")
            else:
                print(f"FAIL: latest release fetch failed: {api_error}")
                return 2
    verdict = appmod.App._update_rule(tag, pre, manual=True,
                                      test_build=False)
    print(f"installed: v{from_ver}")
    print(f"source:    v{source_ver}")
    print(f"engine:    {engine}")
    print(f"latest:  {tag or '<none>'}  prerelease={pre}")
    print(f"verdict: {verdict}")
    print(f"asset:   {asset or '<no usable HookIP.exe>'}")
    print(f"sha256:  {sha_asset or '<no matching .sha256 asset>'}")
    asset_ok = bool(asset) and _probe_asset(asset)
    sha_ok = bool(sha_asset) and bool(_fetch_sha_digest(sha_asset))
    print(f"asset check: {'OK (reachable)' if asset_ok else 'FAILED'}")
    print(f"sha256 check: "
          f"{'OK (valid 64-hex digest)' if sha_ok else 'FAILED'}")
    failed = False
    if expect and expect.lstrip("vV") != source_ver:
        print(f"FAIL: --expect-tag {expect!r} does not match the published "
              f"source version v{source_ver}")
        failed = True
    if expect and tag != expect:
        print(f"FAIL: latest tag is {tag!r}, expected {expect!r}")
        failed = True
    if verdict != "update":
        if verdict in ("current", "ahead"):
            print("NOTE: the published tag is not newer than v" + from_ver
                  + " (rule 13 allows this), so this release does not prove "
                  "the upgrade path; publish a newer tag to prove it.")
        else:
            print(f"FAIL: the app would NOT offer this as an update "
                  f"(verdict={verdict}; publish a NEWER tag than v{from_ver})")
        failed = True
    if not asset:
        print("FAIL: no runnable HookIP.exe asset matches this build's "
              "architecture.")
        failed = True
    elif not asset_ok:
        print("FAIL: the published HookIP.exe URL is missing or refused "
              "the asset probe.")
        failed = True
    if not sha_asset:
        print("FAIL: the release has no published .sha256 asset for the "
              "chosen exe - the one-click download would have no published "
              "checksum.")
        failed = True
    elif not sha_ok:
        print("FAIL: the published .sha256 asset is missing, unreachable, "
              "or does not contain a valid 64-hex digest.")
        failed = True
    if failed:
        return 1
    print(f"OK: {tag} makes v{from_ver} offer an update with a reachable "
          "exe + published valid .sha256 asset.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
