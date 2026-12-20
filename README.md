<div align="center">

<img src="assets/hookip_256.png" width="120" alt="HookIP logo">

# HookIP

### Get past DNS poisoning and SNI filtering — without admin, a VPN or a driver.

One portable `.exe`. Double-click, press **Start**. Press **Stop** and your
original Windows settings come back exactly as they were.

[![Release](https://img.shields.io/github/v/release/justcamop555-pixel/HookIP?style=for-the-badge&label=latest&color=2ea44f)](https://github.com/justcamop555-pixel/HookIP/releases/latest)
[![Checks](https://img.shields.io/badge/checks-5%2C700%2B-brightgreen?style=for-the-badge)](tests/run_all.py)
[![License](https://img.shields.io/badge/license-MIT-blue?style=for-the-badge)](LICENSE)
[![Windows](https://img.shields.io/badge/windows-10%20%7C%2011-0078d4?style=for-the-badge)](#requirements)
[![No admin](https://img.shields.io/badge/no%20admin-%E2%9C%93-2ea44f?style=for-the-badge)](#what-hookip-will-never-do)

</div>

---

## The problem, and the fix

Most "blocked websites" are blocked in one of two cheap ways:

| How it is blocked | What the network does | What HookIP does instead |
|---|---|---|
| **SNI filtering** | Reads the site name — sent in plain text in the first packet of every HTTPS connection — and drops it | **Splits that packet into tiny pieces**, so no single piece carries the whole site name |
| **DNS poisoning** | Hands your PC a fake address for the blocked site | Looks names up over **encrypted DNS (DoH)** from five providers, at their IP addresses, with no name to block |

Neither trick needs root, a service, a driver or a TUN adapter. HookIP is a
**local system proxy** on `127.0.0.1`: ordinary, standard-user networking.

> **Not** an anonymity tool. Your TLS stays end-to-end encrypted exactly as
> before, your IP is unchanged, and nothing is routed through a third party.
> What changes is only *how* your first handshake looks on the wire.
>
> **Not** a VPN replacement. HookIP also works *with* one — it recognizes ten
> VPNs, says when a full tunnel already does the job, and does not pretend
> when it doesn't.

<br>

## Install

```powershell
irm https://github.com/justcamop555-pixel/HookIP/releases/latest/download/install.ps1 | iex
```

That downloads the latest release and starts it, with the SHA-256 checked
first. Prefer the manual route? Grab **[`HookIP.exe`](https://github.com/justcamop555-pixel/HookIP/releases/latest)**
and its `.sha256`, verify, run. No Python, no runtime, no installer.

The exe isn't code-signed, so SmartScreen may ask once — **More info → Run anyway**.

<br>

## What HookIP will never do

These are promises, not features. Each one is covered by the test battery.

- **Never asks for admin.** No elevation prompt, no services, no drivers, no firewall rules, no machine-wide settings. If a fix would need admin, it is offered as an *optional diagnostic* with the exact command — never as the way the app works.
- **Never leaves you offline.** Your proxy settings are backed up (encrypted **and** as a plaintext recovery script), and **two** independent watchdog processes restore them within milliseconds if HookIP dies, freezes, is force-killed, or the machine shuts down.
- **Never installs a certificate or taps your traffic.** Nothing is decrypted, nothing is proxied through anyone else. HookIP only re-cuts packets that were already going to the real server, then relays the rest byte for byte.
- **Never phones home uninvited.** One quiet update check starts 6 s after launch; it never downloads or installs anything by itself, and it tells you only when a newer version exists. Error reports are opt-in and redacted before they leave the machine. **[How updating actually works →](#downloads--updates)**
- **Never stores plaintext browsing history.** The session log *is* a browsing history, so it is DPAPI-encrypted line by line, and the key is split between two DPAPI-wrapped halves.
- **Never asks you to trust it blindly.** No pip dependencies: one small native helper (Rust, with a C++ reference build) compiles in this repo, from source, against a Python parser that is kept as the permanent fallback.

<br>

## How it works

```text
  your browser / app
          │  CONNECT example.com:443   (Windows system proxy → 127.0.0.1)
          ▼
 ┌─────────────────────┐   1. read the site name from the ClientHello
 │        HookIP       │   2. resolve it over DoH (in parallel, voted)
 │  local proxy thread │   3. rewrite the first packet into tiny segments
 └─────────────────────┘   4. relay both directions, byte for byte
          │
          ▼
   the real server  ←──  a DPI filter sees only confetti: no hostname
```

The rest of the connection is untouched. After the handshake, HookIP is a
plain TCP relay — as fast as the network allows.

- **Four fragmentation strategies** (`smart` by default, plus `chunk`, `random` and the compatibility-first `coarse`), with one hard rule that survives all of them: **no single TCP segment ever carries the whole hostname**, even if you raise the fragment size for compatibility. A handshake that cannot be parsed at all goes out in random 1–3-byte pieces.
- **Adaptive retry.** Every kill is remembered per host. HookIP backs off, escalates to stealthier fragments, and gives a fully-killed host one second round with its hardest split before it gives up — then says so in plain language.
- **Human-verification friendly.** Anti-bot engines (Arkose, hCaptcha, Cloudflare Turnstile) fingerprint fragmented handshakes and loop "try again". Their hosts get an unfragmented handshake first, with fragmentation kept as fallback.
- **Verified DNS verdicts.** NXDOMAIN is a *vote*: one filtering resolver cannot kill a domain. A trusted NODATA answer short-circuits the fallback chain, DNS-filter block pages are recognized and named instead of served, and 10 parallel connections cause one lookup, not ten.
- **The dashboard names the site, not the IP.** Browsers send `CONNECT 93.184.216.34:443`, so the SNI is read from the handshake HookIP already holds — three CDN edges of one site collapse into one row.

Engineering detail: [`native/README.md`](native/README.md) ·
[`docs/CHANGELOG.md`](docs/CHANGELOG.md)

<br>

## What's in it

| Area | What you get |
|---|---|
| **Start / Stop** | One click, with a live dashboard: connections, sent/received, failed, blocked, a traffic graph and top domains |
| **Rescue** | *↻ Restore internet* at any time — even after a crash, even for a previous session |
| **Tray** | ✕ hides to the tray and keeps protecting; the menu restores, toggles, checks for updates, exits |
| **Tabs** | Dashboard · Activity log · Settings · Diagnostics · FAQ — a tooltip on every control, including disabled ones |
| **Proxy modes** | `manual`, self-served `pac`, or `both` for the widest app coverage |
| **Upstream proxy** | Chain through the network's proxy or a VPN's local HTTP proxy — credentials kept verbatim, masked in logs; a self-loop is refused |
| **Dead upstream** | Not a death sentence: after three dead attempts HookIP tries direct, and a proxy that *refuses* is respected |
| **CLI tools** | Optional `HTTP_PROXY` / `HTTPS_PROXY` for git, curl, pip and npm — never overwrites another tool's values, cleaned up on stop and crash |
| **Excluded domains** | Wildcards and pasted URLs; one verdict per pattern on every side (tunnel, PAC, Windows bypass list) |
| **VPN aware** | Ten VPNs, three honesty levels, a 30-second watcher, installed-but-closed VPNs found in the registry |
| **Filter detection** | NextDNS, ControlD, Cisco Umbrella/OpenDNS and on-path rewrites are *named*, plus Windows NRPT and system DoH policy |
| **Diagnostics** | One-click checks: system & antivirus, every DoH resolver, port availability, an end-to-end tunnel test, native parser status, and a redacted copy-report |
| **Crash safety** | Twin watchdogs, heartbeat monitoring, sleep/resume awareness, proxy-drift self-heal, shutdown/logoff restore, `RunOnce` restore, recovery-script fallback |
| **Anti-tamper** | A debugger on HookIP or its watchdogs is named loudly; RE toolchains are spotted; a failed sweep is reported as *stale*, never as a green "all clear" |
| **Data protection** | DPAPI-encrypted logs and settings, split per-install key, length padding, ACL-hardened folders and key |

<br>

## Requirements

| | |
|---|---|
| **OS** | Windows 10 or 11 — the published exe is x64 (an ARM64 build runs without the native helper; the Python parser is the fallback) |
| **Rights** | A normal user account — no admin, ever |
| **Runtime** | None. The release is a single self-contained `.exe` (~14 MB) |
| **From source** | Python 3.9+ with `tkinter` (bundled with python.org). Nothing else |

**Browsers and apps:** anything that follows the Windows system proxy — Chrome,
Edge, Firefox (set to *Use system proxy settings*), Steam, Discord and most
game launchers. Apps that read the proxy only at start-up need a restart after
pressing Start.

Details: **[docs/SETUP.md](docs/SETUP.md)** · Problems:
**[docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)**

<br>

## Trust it by running it

```bat
python tests\run_all.py
```

The suite is deliberately hostile to itself. It refuses to count a check that
did not run, rejects a summary that disagrees with its own output, refuses any
network connection outside loopback, and restores — then **fails the run** on —
any change to your real Windows proxy settings.

| | |
|---|---|
| Suites | **74**, from parsers and fuzzing to real sockets, real child processes and a real Tk window |
| Checks | **5,700+** — the exact total is printed by the runner, so it is never stale documentation |
| Types | pinned Pyright over `hookip/` + `tests/` — the same engine as VS Code's Pylance, run inside the battery |
| Secrets | every tracked file, the staged index and `git log -p`, scanned for credentials before a push |

<br>

## Downloads & updates

| Version | Build | Notes |
|---|---|---|
| **v1.3.3** — latest | [`HookIP.exe`](https://github.com/justcamop555-pixel/HookIP/releases/latest) + `.sha256` | Portable, ~14 MB, no Python |

Every release is built from this repository and uploaded with its checksum.
**The repository itself is source-only** — no binaries are committed.

```powershell
Get-FileHash .\HookIP.exe -Algorithm SHA256    # compare with HookIP.exe.sha256
```

### What the updater does — exactly

No surprises, and nothing happens without you:

| When | What happens |
|---|---|
| **6 s after launch** | One automatic check. It reads a version number and nothing else — no download, no install, no toast if you are current. |
| **Every 30 min after** | While there is nothing new, the check quietly repeats. It stops after it finds a release (you already have the answer), when you download, or when HookIP closes. |
| **A newer version exists** | **Settings → Updates** shows *update available* and enables **⬇ Download**. The header pill and the tray menu offer **Check for updates**. **Nothing downloads until you click Download.** |
| **You click Download** | The exe is fetched from GitHub over https with every redirect checked, then verified against the release's `.sha256`. A mismatch **deletes** the file; if no checksum can be obtained at all the download is **refused**. |
| **Download verified** *(packaged build)* | It **installs itself**: your old exe is renamed `.old`, the new one takes the same name and folder, HookIP closes cleanly, restores your internet settings, and relaunches. One click, no wizard. |
| **Download verified** *(running from source)* | An **▶ Install now** button — a source run never renames `python.exe`. |
| **Test build** | Never updates itself; points you at the Releases page instead. |
| **Your build is newer** | `build ahead of GitHub`. No downgrade is ever offered. |
| **A pre-release is newest** | `pre-release ignored` — automatic checks stay on the stable channel. A **manual** check still offers it. |

**The only network calls are:** the update check, a download you clicked, and
an error report you opted into. Everything else is loopback.

To upgrade by hand instead: download the new exe, close HookIP, replace the
old file. Details: **[docs/SETUP.md#updating](docs/SETUP.md#updating)**.

<br>

## Questions people actually ask

| Question | Answer |
|---|---|
| Do I need administrator rights? | No. HookIP is a standard-user app; nothing it does requires elevation. |
| Do I need Python installed? | No — the release exe carries its own runtime. Python is only for running from source. |
| Will it slow my connection down? | After the handshake it is a plain TCP relay. The overhead is a local hop, not a detour. |
| Does it hide my IP or encrypt me? | No. It defeats DPI-based blocking, nothing more. Your traffic was already TLS-encrypted; use a VPN for anonymity. |
| How do I go back to normal? | Press **Stop**, close HookIP, or use **↻ Restore internet**. Watchdogs restore your settings even if HookIP is killed. |
| Sites are still blocked? | Open **Diagnostics** and run the checks — they usually name the cause (DNS filter, antivirus HTTPS scanning, a dead route, Store-app isolation). Then see [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md). |

The long form lives in [`docs/FAQ.txt`](docs/FAQ.txt).

<br>

## Limitations

- **SNI-based blocking only.** It does not hide your IP, encrypt anything further, or change your DNS provider — deep packet inspection that looks at *content* is out of scope.
- **Not a malware or content filter.** It resolves around filtering resolvers *for privacy and anti-censorship*; if your network relies on DNS blocking for malware, enforce that at the endpoint.
- **Antivirus HTTPS scanning** (ESET, Kaspersky, …) can undo the fragmentation; disable its SSL scanning if sites stay blocked.
- **QUIC / HTTP-3** cannot be fragmented; browsers fall back to TCP automatically.
- **Windows services** (Store downloads, Windows Update) bypass the user proxy by design.
- **Microsoft Store / UWP apps** live in an AppContainer that cannot reach loopback until an admin grants a one-time exemption; Diagnostics names the exact command as an *optional* step.
- **One host is deliberately direct.** `deepai.org` — the AI app this was built with — is kept out of the tunnel so its long-lived API and download flows stay stable. Those hosts are online, but not DPI-protected.
- **Firefox** must be set to *Use system proxy settings*.

<br>

## Project map

```text
HookIP/
├── hookip/              the application package (proxy, DoH, UI, tray, safety)
├── native/              optional native helper (Rust crate + C++ reference) + its C++ test suite
├── packaging/           build scripts, version resource, server-side repair SQL
├── tests/               the battery (run_all.py) + its own network blocker
│   └── data/            fixture folders used by the uploader suite
├── docs/                FAQ, changelog, setup, troubleshooting, developer notes
├── assets/              logo (published + test), screenshot, pinned CA certs
├── run_hookip.py        source entry point
├── install.ps1          one-line installer (also attached to each release)
└── LICENSE              MIT
```

More: **[docs/SETUP.md#project-layout](docs/SETUP.md#project-layout)** ·
**[docs/CONTRIBUTING.md](docs/CONTRIBUTING.md)** ·
**[docs/CHANGELOG.md](docs/CHANGELOG.md)** ·
**[docs/README.miuix.md](docs/README.miuix.md)** (the calm, MIUI-style edition) ·
**[native/README.md](native/README.md)**

<br>

## License & disclaimer

MIT — see [LICENSE](LICENSE). Inspired by [SNIper](https://github.com/Reuzola/SNIper) (MIT).

HookIP is published for educational and personal use, to reach content that is
legally available to you but blocked by ISP-level filtering. Use it in
accordance with your local laws. It does not encrypt traffic or provide
anonymity — your existing TLS encryption stays intact end-to-end.

<sub>Built with Python's standard library only, plus one small native helper compiled from source (Rust, with a C++ reference build).</sub>
