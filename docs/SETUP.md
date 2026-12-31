# Setup

Everything about getting HookIP running, running it the way *you* want, and
building it from source. If something already broke, go to
[TROUBLESHOOTING.md](TROUBLESHOOTING.md) instead.

- [Requirements](#requirements)
- [Install](#install)
- [First run](#first-run)
- [Running from source](#running-from-source)
- [Portable mode](#portable-mode)
- [Data locations](#data-locations)
- [Updating](#updating)
- [Uninstalling](#uninstalling)
- [Building the exe yourself](#building-the-exe-yourself)
- [Project layout](#project-layout)

---

## Requirements

| | |
|---|---|
| **OS** | Windows 10 or Windows 11 |
| **CPU** | x64 (`HookIP_x64.exe`, published as `HookIP.exe`). An ARM64 build runs too, without the native helper (the Python parser is the fallback); the published release is x64 |
| **Rights** | A normal user account. No admin, no services, no drivers |
| **Runtime** | None for the release exe. From source: Python 3.9+ with `tkinter` (included in the python.org installer) |
| **Disk** | ~15 MB for the exe; data normally lives in `%LOCALAPPDATA%\HookIP` |

**Browsers:** Chrome, Edge, Firefox (must be set to *Use system proxy
settings*), Opera, Brave and anything else that follows the Windows system
proxy. **Apps:** Steam, Discord, Spotify, Epic and most launchers — restart apps
that read the proxy only at start-up.

**What does not go through a user proxy:** Windows services (Store downloads,
Windows Update), and Store/UWP apps until an admin grants them a loopback
exemption (see [TROUBLESHOOTING.md](TROUBLESHOOTING.md#store-and-uwp-apps)).
That exemption is optional and was never required for HookIP itself to work.

---

## Install

### One line

```powershell
irm https://github.com/justcamop555-pixel/HookIP/releases/latest/download/install.ps1 | iex
```

The installer enforces TLS 1.2 (so it works on older Windows PowerShell 5.1),
prefers the GitHub CLI when present, falls back from the GitHub API to the
release redirect URL when one route is blocked, refuses anything that is not a
real PE executable, verifies the SHA-256 before starting it, and reuses an
existing HookIP download when it is already there. It is also attached to each
release, so it works where `raw.githubusercontent.com` is blocked.

### Manual

1. Open [Releases](https://github.com/justcamop555-pixel/HookIP/releases/latest).
2. Download `HookIP.exe` and `HookIP.exe.sha256`.
3. Verify:

   ```powershell
   Get-FileHash .\HookIP.exe -Algorithm SHA256
   Get-Content .\HookIP.exe.sha256
   ```

   The two hashes must match. If they do not, delete the download.
4. Run `HookIP.exe`. Put it wherever you like — Desktop, a tools folder, a USB
   stick.

> **SmartScreen:** the exe is not code-signed, so the first launch may show
> *"Windows protected your PC"*. Choose **More info → Run anyway**. That prompt
> is caused by the missing signature, not by a detection; see
> [TROUBLESHOOTING.md](TROUBLESHOOTING.md#smartscreen-and-antivirus).

---

## First run

1. **Start.** Press the green **Start** button. A toast confirms HookIP is
   protecting you; the dashboard begins counting connections.
2. **Browser check.** Open the site that was blocked. The dashboard's *Top
   domains* names the site (not an IP) once it connects.
3. **Settings to consider:**
   - **Start with Windows** — per-user autostart (HKCU `Run` key, no admin).
   - **Start again after sleep** — on by default; resume re-applies protection
     unless you pressed Stop while the machine slept.
   - **CLI tools** — sets `HTTP_PROXY`/`HTTPS_PROXY` (plus a portable
     `NO_PROXY`) while HookIP runs, for git, curl, pip and npm (they ignore
     the Windows system proxy). Windows `<local>` has no portable `NO_PROXY`
     form; single-label names from ProxyOverride are transferred as suffixes,
     and a `?`/non-`*.domain` `*` glob needs an explicit exact exclusion if
     CLI tools must bypass HookIP. CPython's urllib ignores CIDR tokens in
     `NO_PROXY` (see the FAQ for parser limits).
   - **Excluded domains** — sites that should bypass HookIP in every mode
     (paused while an upstream proxy is configured, because direct connections
     are blocked on such a network).
4. **Stop.** Press **Stop** when you are done. Your original proxy settings are
   restored instantly.

**Tray behaviour:** pressing **X** hides HookIP to the tray and keeps
protecting. Use the tray menu to show it again, toggle it, check for updates or
exit for real. Settings → *Hide to tray on X* turns that off.

**Restore internet (↻):** the rescue button. It works at any time — after a
crash, after a force-kill, and for leftovers from a previous session.

---

## Running from source

```bat
python run_hookip.py
```

Requirements: Python 3.9+ from [python.org](https://www.python.org/downloads/)
with the *tcl/tk* option (it is on by default). **No other packages** — HookIP
uses the standard library only.

Useful switches:

| Command | What it does |
|---|---|
| `python run_hookip.py` | Start the desktop app |
| `python run_hookip.py --native-check` | Exit code 0 if the native helper DLL loads; prints why when it does not, and also reports whether the Rust core DLL loaded (`core rust` / `core unavailable: ...`) |
| `python run_hookip.py --hookip-watchdog <backup> <ppid> <stop_event>` | Internal: the crash-safety watchdog HookIP spawns for itself |
| `HOOKIP_NATIVE=0` (environment) | Force the pure-Python parser, even when the DLL is present |
| `HOOKIP_ALLOW_DEBUG=1` (environment) | Developer opt-out of the own-process debugger hard block/Start refusal (watchdog-child and RE-tool warnings stay advisory) |

---

## Portable mode

Create an **empty file named** `HookIP.portable` next to `HookIP.exe`. Settings,
encrypted logs, the crash backup and `restore.cmd` then live in that folder
instead of `%LOCALAPPDATA%\HookIP`.

It is opt-in through the marker file on purpose: an existing install can never
silently move its data. Caveats (from the FAQ):

- The encryption key is **machine-bound** (DPAPI). Copied to another PC, the
  encrypted logs and settings cannot be opened.
- The key registry half lives under `HKCU`, so a portable copy is still tied to
  the Windows account that first ran it.
- Do not remove the folder while HookIP is running.

---

## Data locations

| What | Default | Portable mode |
|---|---|---|
| Settings (encrypted) | `%LOCALAPPDATA%\HookIP\settings.json` | `<exe folder>\settings.json` |
| Session logs (encrypted `.hlog`) | `%LOCALAPPDATA%\HookIP\logs\` | `<exe folder>\logs\` |
| Encrypted proxy backup | `%LOCALAPPDATA%\HookIP\proxy_backup.json` | `<exe folder>\` |
| Last-resort recovery script | `restore.cmd` (deleted as soon as any restore succeeds) | same folder |
| Key half B | `keystore3.bin` in the data folder | same |
| Key half A (no whole-key fallback) | `HKCU\Software\HookIP` | same (always) |

Logs are DPAPI-encrypted line by line, settings whole, and both storage
locations are ACL-hardened to your account plus SYSTEM. Purging happens by
retention (14 days by default).

---

## Updating

HookIP updates **only after you ask it to**. One quiet check runs 6 seconds
after the first paint and repeats every 30 minutes while there is nothing new,
so a new version is noticed without you watching — but a check reads only
release metadata (tag, pre-release flag, notes and asset names). It never
downloads and never installs anything by itself, and
the repeat stops once a release is found (you already have the answer).

**Settings → Maintenance → Check for updates** (or the tray menu) also checks
on demand; a manual check lists the recent releases, so a newer pre-release
is offered too. The header pill opens the release page when a newer version
is known, and otherwise checks on demand.

| Result | Meaning |
|---|---|
| *update available: vX.Y.Z* | Newer release published |
| *up to date* | You are on the latest stable tag |
| *pre-release vX.Y.Z exists — stable stays installed* | An automatic check ignores pre-releases; a manual check still offers one |
| *build ahead of GitHub* | A local build is newer than any published tag — no downgrade is ever offered |

Download → checksum verified against the release's `.sha256` asset or the
digest in the release notes (mismatch deletes the file; if no checksum can be
obtained the download is refused) → on a **packaged build the verified
download installs itself**: the old exe is renamed `.old`, the new one takes
the same name and folder, HookIP closes cleanly, restores your internet
settings, and relaunches. If the folder is not writable (e.g. Program Files),
the new version starts from `Downloads` instead and the old copy stays. A
failed swap or relaunch restores the old exe, shows *install failed — …* in
Settings and re-enables the button for a retry. Running **from source** you
get an **▶ Install now** button instead, because a source run must not
rename `python.exe`. Update bytes come from GitHub only, over https, with
every redirect checked; an untrusted redirect aborts the download.

To upgrade by hand instead: download the new exe, close HookIP, replace the
old file.

---

## Uninstalling

1. Press **Stop** (or **↻ Restore internet**) and exit HookIP.
2. Delete `HookIP.exe` (and `HookIP.portable` / `FAQ.txt` beside it, if present).
3. Optional clean-up:
   - `%LOCALAPPDATA%\HookIP` — settings and logs.
   - `HKCU\Software\HookIP` — the key half.
   - Settings → *Start with Windows* off (removes the `HKCU\Run` entry) before
     deleting the file.
4. If Windows proxy settings were ever left pointing at HookIP (it should not
   happen — watchdogs exist for exactly this), *Settings → Network & Internet →
   Proxy* → turn *Use a proxy server* off, or run the *Restore internet* button
   from a still-installed copy.

---

## Building the exe yourself

```bat
packaging\build_exe.bat             :: published build: blue icon, HookIP_<arch>.exe
packaging\build_exe.bat test        :: local test build: orange icon, HookIP-Test_<arch>.exe
packaging\build_exe.bat fast        :: skip --clean and the pip check (developer loop)
packaging\build_exe.bat test fast   :: arguments in any order
```

- Requires 64-bit Python and PyInstaller as an optional **build** tool. The
  script never runs pip or reaches the network itself: if PyInstaller is
  missing it stops and prints the exact command (`python -m pip install
  pyinstaller`). HookIP itself has no pip dependencies. A 32-bit interpreter is
  refused outright: the published name must describe the binary.
- x64 builds also compile the native helpers first (Rust `cargo` for the
  shipping DLLs, MSVC for the import library and the C++ test exe, see
  [`native/README.md`](../native/README.md)); if that fails, the exe is **not**
  built, because shipping without it would silently fall back to the slow parser
  and Python update path. The script then verifies with `dumpbin` that the
  parser DLL exports all 39 symbols the Python bridge calls and
  `HookIPCore.dll` exports all 62 pure-logic/updater/proxy/firewall/diagnostic
  symbols.
- The version resource is generated from `hookip/__init__.py::__version__` on
  every build — the checked-in `packaging/version_info.txt` is only a template.
- A failed build restores the previous exe instead of leaving a half-written one.
- The published name copy is `HookIP.exe` + `HookIP.exe.sha256`, produced from
  `HookIP_x64.exe`.
- The test build is visually different (orange icon, `· TEST` in the titles) so it
  can never be mistaken for, or uploaded over, a published release.

For the full release procedure (test battery twice, live update check, VM
install test) see [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Project layout

```text
HookIP/
├── hookip/                     the application package
│   ├── app.py                  the Tk UI, dashboard, tabs, Start/Stop sequence
│   ├── proxy.py                the local HTTP CONNECT proxy
│   ├── tlsfrag.py              ClientHello parsing, planning and fragmentation
│   ├── hotpath.py              the shared native/Python plan contract
│   ├── native.py               the native parser bridge (39 exports, fallback)
│   ├── rustcore.py  updatecheck.py   core bridge + Rust update engine (fallback)
│   ├── nativeinfo.py  nativehandlers.py   per-strategy native/Python routing
│   ├── doh.py                  SNI-less DNS-over-HTTPS + fallbacks
│   ├── dnsmsg.py               DNS wire format
│   ├── winproxy.py             Windows proxy settings (WinINET + registry)
│   ├── watchdog.py             the crash-safety watchdog process
│   ├── config.py               settings, portable mode, paths
│   ├── dataguard.py            DPAPI encryption, split key, ACLs
│   ├── diag*.py                diagnostics, report redaction, opt-in upload
│   ├── vpn.py  netif.py  uwp.py      environment awareness
│   ├── notify.py  tray.py  tooltips.py  faq.py  ...   UI support
│   └── __init__.py             __version__ / __build_id__
├── native/                     optional native helpers (x64)
│   ├── hookip_native/src/      the shipping Rust parser crate (lib.rs, spark.rs, layout.rs)
│   ├── hookip_core/src/        the zero-dep pure-logic + update Rust crate
│   │                           (incl. update.rs, reach.rs, notify.rs, perf.rs)
│   ├── hookip_native.cpp/.h    the C++ reference implementation + the ABI header
│   ├── tests/test_native.cpp   standalone C++ suite (drives the Rust DLL)
│   └── README.md               the developer notes for this folder
├── packaging/
│   ├── build_exe.bat           PyInstaller build (published / test / fast)
│   ├── build_native.bat        Rust + MSVC build of the parser helper and its C++ suite
│   ├── build_core.bat          offline Rust build + tests of HookIPCore.dll
│   ├── gen_version_info.py     generates the PE version resource
│   ├── gen_aero_assets.py      regenerates the Aero logos, icons and button face sheets
│   ├── version_info.txt        template only
│   └── supabase_diagnostics.sql  server-side schema + self-verifying repair
├── tests/                      the battery — `python tests\run_all.py`
│   ├── run_all.py              the runner (suite list, TOTAL, canaries)
│   ├── _netblock/              refuses every non-loopback connection
│   ├── check_update_live.py    post-publish live update check (manual)
│   └── data/                   fixture folders the uploader suite writes into
├── docs/
│   ├── FAQ.txt                 the single FAQ source (bundled beside the exe)
│   ├── CHANGELOG.md            release notes
│   ├── SETUP.md                this file
│   ├── TROUBLESHOOTING.md      symptom → cause → fix
│   ├── CONTRIBUTING.md         tests, conventions, release procedure
│   └── README.miuix.md         the MIUI-style README edition
├── assets/
│   ├── hookip*.ico / *.png     published (blue) + test (orange) Aero orb icons
│   ├── aero/                   generated logo masters + glossy button face sheets
│   ├── screenshot.png          window screenshot (Aero theme)
│   └── certs/                  pinned CA roots for the bundled DoH resolvers
├── run_hookip.py               source entry point + internal switches
├── install.ps1                 one-line installer (attached to each release)
├── pyrightconfig.json          type checking scope
├── .gitignore
├── LICENSE                     MIT
└── README.md                   the front page
```

Everything the app needs at run time is inside `hookip/`, `assets/` and
`docs/FAQ.txt`. `tests/`, `native/tests/` and `packaging/` never ship in the exe.

---

*Next: [TROUBLESHOOTING.md](TROUBLESHOOTING.md) if something is not working,
[CONTRIBUTING.md](CONTRIBUTING.md) if you want to change the code.*
