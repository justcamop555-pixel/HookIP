"""Generate the PyInstaller version resource from the LIVE version.

Single source of truth: hookip/__init__.py __version__. The checked-in
packaging/version_info.txt is only a TEMPLATE — the old build passed it
as-is, and its filevers (1,2,17) had already drifted behind the string
version '1.2.18' inside the same file, so the published v1.2.18 exe
reported 1.2.17 in its binary version resource. This generator stamps
the current __version__ and the actual output exe name into the
template every build, so the two can never disagree again.

Developer tool. Usage:
    python packaging/gen_version_info.py [--template FILE] [--out FILE]
                                         [--exe-name HookIP.exe]
(prints the resource to stdout when --out is not given)
"""
import argparse
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--template",
                    default=os.path.join(HERE, "version_info.txt"))
    ap.add_argument("--out", default="")   # "" = stdout
    ap.add_argument("--exe-name", default="HookIP.exe")
    args = ap.parse_args()

    from hookip import __version__
    # up to FOUR numeric components (v1.2.20.150): a 3-part-only
    # stamp would put 1.2.20.0 in the exe resource while the live
    # version said 1.2.20.150 - the exact stale drift this prevents.
    # SUFFIXES ARE NOT PART OF THE QUAD: a dev/test version such as
    # "1.4.0-dev" or "1.4.0+build.7" used to make int() raise ValueError,
    # aborting the build with a traceback. Take the numeric core before
    # any '-' or '+' suffix; fail with a clear message if there is none.
    _core = str(__version__).strip().split("+", 1)[0].split("-", 1)[0]
    parts = []
    for _p in _core.split(".")[:4]:
        _m = re.match(r"\d+", _p.strip())
        if not _m:
            break
        parts.append(int(_m.group(0)))
    if not parts:
        print(f"version has no numeric component: {__version__!r}",
              file=sys.stderr)
        return 1
    while len(parts) < 3:
        parts.append(0)
    while len(parts) < 4:
        parts.append(0)
    quad = tuple(parts)
    quad_txt = ", ".join(str(n) for n in quad)
    ver_txt = ".".join(str(n) for n in parts)  # full display version

    try:
        with open(args.template, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        print(f"version template unreadable: {exc}", file=sys.stderr)
        return 1

    def _sub_filevers(m: "re.Match[str]") -> str:
        # keep the 4-tuple arity of the original line
        arity = m.group(1).count(",") + 1
        nums = [str(quad[i]) for i in range(min(4, arity))]
        return m.group(0).replace(m.group(1), ", ".join(nums))

    # the StringStruct fields are the comma form StringStruct('X', 'v') —
    # a regex expecting "FileVersion '1.2.3'" matched NOTHING (the values
    # were never stamped, and a template already carrying the right
    # version passed the verification by accident)
    text = re.sub(r"filevers=\(([^)]*)\)", _sub_filevers, text)
    text = re.sub(r"prodvers=\(([^)]*)\)", _sub_filevers, text)
    text = re.sub(r"(StringStruct\('FileVersion',\s*')[^']*('\))",
                  lambda m: f"{m.group(1)}{ver_txt}{m.group(2)}", text)
    text = re.sub(r"(StringStruct\('ProductVersion',\s*')[^']*('\))",
                  lambda m: f"{m.group(1)}{ver_txt}{m.group(2)}", text)
    text = re.sub(r"(StringStruct\('OriginalFilename',\s*')[^']*('\))",
                  lambda m: f"{m.group(1)}{args.exe_name}{m.group(2)}", text)

    # the stamps must MATCH the live version — a generator bug must fail
    # the build, not ship another stale resource
    if f"'{ver_txt}'" not in text or f"({quad_txt})" not in text:
        print("version stamp verification failed — template did not "
              "accept the substitutions", file=sys.stderr)
        return 1

    if args.out:
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(args.out)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
