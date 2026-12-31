<div align="center">

<img src="assets/hookip_256.png" width="120" alt="HookIP logo">

# HookIP

### Get past DNS poisoning and SNI filtering — without admin, a VPN or a driver.

One portable `.exe`. Double-click, press **Start**. Press **Stop** and your
original Windows settings come back exactly as they were.

[![Release](https://img.shields.io/github/v/release/justcamop555-pixel/HookIP?style=for-the-badge&label=latest&color=2ea44f)](https://github.com/justcamop555-pixel/HookIP/releases/latest)
[![Checks](https://img.shields.io/badge/checks-7%2C235-brightgreen?style=for-the-badge)](tests/run_all.py)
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
- **Never leaves you offline.** Your proxy settings are backed up (encrypted **and** as a plaintext recovery script), and **two** independent watchdog processes restore them immediately if HookIP dies or is force-killed (typically within milliseconds), within a second if its window freezes, and on shutdown/logoff (with a `RunOnce` fallback).
- **Never installs a certificate or taps your traffic.** Nothing is decrypted, nothing is proxied through anyone else. HookIP only re-cuts packets that were already going to the real server, then relays the rest byte for byte.
- **Never phones home uninvited.** One quiet update check starts 6 s after launch; it never downloads or installs anything by itself, and it tells you only when a newer version exists. Error reports are opt-in and redacted before they leave the machine. **[How updating actually works →](#downloads--updates)**
- **Never stores plaintext browsing history.** The session log *is* a browsing history, so it is DPAPI-encrypted line by line, and the key is split between two DPAPI-wrapped halves.
- **Never asks you to trust it blindly.** No pip dependencies: two small native helpers (Rust, with a C++ reference build) compile in this repo, from source — the packet parser and the pure-logic/update core — against Python implementations that are kept as the permanent fallback.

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
   the real server  ←──  a segment-by-segment DPI filter sees only confetti: no hostname
```

The rest of the connection is untouched. After the handshake, HookIP is a
plain TCP relay — as fast as the network allows.

- **Three selectable fragmentation strategies** (`smart` by default, plus `chunk` and `random`) and an automatic compatibility-first `coarse` fallback, with one hard rule that survives all of them: **no single TCP segment ever carries the whole hostname**, even if you raise the fragment size for compatibility. A handshake that cannot be parsed at all goes out in random 1–3-byte pieces. Deliberately unfragmented `raw` attempts (below and excluded hosts) are the exception, by design.
- **Adaptive retry.** Every kill is remembered per host. HookIP backs off, escalates to stealthier fragments, and gives a fully-killed host one second round with its hardest split before it gives up — then says so in plain language.
- **Human-verification friendly.** Anti-bot engines (Arkose, hCaptcha, Cloudflare Turnstile, reCAPTCHA) fingerprint fragmented handshakes and loop "try again". Challenge-engine hosts always open with an unfragmented handshake; the wider platform list (Roblox and its CDNs, …) opens unfragmented on a fresh host and keeps raw as fallback once a fragmented strategy has proved better on that network.
- **Verified DNS verdicts.** NXDOMAIN is a *vote*: one filtering resolver cannot kill a domain. A trusted NODATA answer short-circuits the fallback chain, DNS-filter block pages are recognized and named instead of served, and 10 parallel connections cause one lookup, not ten.
- **The dashboard names the site, not the IP.** Some clients resolve the name themselves and send `CONNECT 93.184.216.34:443`; the SNI is read from the handshake HookIP already holds — so the dashboard names the site, not the IP, and three CDN edges of one site collapse into one row.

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
| **Look** | Windows 7 Aero-inspired glass theme: cool blue chrome, white panels, deep-blue stat cards, square glossy generated button faces, a borderless header and a new Aero orb logo (published blue / test orange) |
| **Proxy modes** | `manual`, self-served `pac`, or `both` for the widest coverage among apps that follow the Windows proxy |
| **Upstream proxy** | Chain through the network's proxy or a VPN's local HTTP proxy — credentials kept verbatim, masked in logs; a self-loop is refused |
| **Dead upstream** | Not a death sentence: after three dead attempts HookIP tries direct for up to 20 s per request, and a proxy that *refuses* is respected. A `user:pass@` upstream is treated as required and never bypassed |
| **CLI tools** | Optional `HTTP_PROXY` / `HTTPS_PROXY` plus a portable `NO_PROXY` for git, curl, pip, npm and PowerShell — another tool's proxy variables are never overwritten, a foreign `NO_PROXY` is kept inside the composed list and restored verbatim on stop, and everything HookIP wrote is cleaned up on stop and crash |
| **Excluded domains** | Wildcards and pasted URLs; one verdict per pattern on every side (tunnel, PAC, Windows bypass list). While an upstream proxy is configured, exclusions (and the built-in direct hosts) are paused so nothing attempts a blocked direct connection |
| **VPN aware** | Ten VPNs, three honesty levels, a 30-second watcher, installed-but-closed VPNs found in the registry |
| **Filter detection** | NextDNS, ControlD, Cisco Umbrella/OpenDNS and on-path rewrites are *named*, plus Windows NRPT and system DoH policy |
| **Diagnostics** | One-click checks: system & antivirus, every DoH resolver, port availability, an end-to-end tunnel test, native parser status, and a redacted copy-report |
| **Crash safety** | Twin watchdogs, heartbeat monitoring, sleep/resume awareness, proxy-drift self-heal, shutdown/logoff restore, `RunOnce` restore, recovery-script fallback |
| **Anti-tamper** | A debugger on HookIP itself stops the proxy and refuses Start until restart (`HOOKIP_ALLOW_DEBUG=1` opt-out); a debugger on a watchdog or a known RE tool basename is a throttled warning; user-mode checks, Toolhelp-name based (patchable/renamable); failed sweep is *stale*, never a green "all clear" |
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
| Suites | **84**, from parsers and fuzzing to real sockets, real child processes and a real Tk window |
| Checks | **7,235** — the exact total is printed by the runner, so it is never stale documentation |
| Types | pinned Pyright over `hookip/` + `tests/` — the same engine as VS Code's Pylance, run inside the battery |
| Secrets | every tracked file, the staged index and `git log -p`, scanned for credentials before a push |

<br>

## Downloads & updates

| Version | Build | Notes |
|---|---|---|
| **v1.3.4** — latest | [`HookIP.exe`](https://github.com/justcamop555-pixel/HookIP/releases/latest) + `.sha256` | Portable, ~15 MB, no Python |

Every release is built from this repository and uploaded with its checksum.
**The repository itself is source-only** — no binaries are committed.

```powershell
Get-FileHash .\HookIP.exe -Algorithm SHA256    # compare with HookIP.exe.sha256
```

### What the updater does — exactly

No surprises, and nothing happens without you:

| When | What happens |
|---|---|
| **6 s after launch** | One automatic check. It reads only the release metadata (tag, pre-release flag, notes, asset names) — no asset, checksum or installer is downloaded, nothing is installed, and no toast appears if you are current. |
| **Every 30 min after** | While there is nothing new, the check quietly repeats. It stops after it finds a release (you already have the answer), when you download, or when HookIP closes. |
| **A newer version exists** | **Settings → Maintenance** shows *update available* and enables **⬇ Download**. The header pill opens the release page; the pill, the tray menu and the Settings button offer **Check for updates**. **Nothing downloads until you click Download.** |
| **You click Download** | The exe is fetched from GitHub over https with every redirect checked, then verified against the release's `.sha256` asset (or the digest printed in the release notes). A mismatch **deletes** the file; if no checksum can be obtained at all the download is **refused**. |
| **Download verified** *(packaged build)* | It **installs itself**: your old exe is renamed `.old`, the new one takes the same name and folder, HookIP closes cleanly, restores your internet settings, and relaunches. One click, no wizard. If the exe's folder is not writable (e.g. Program Files), the new version starts from `Downloads` instead and your old copy stays untouched. A failed swap or relaunch restores the old exe and shows *install failed — …* with the button re-enabled so you can retry. |
| **Download verified** *(running from source)* | An **▶ Install now** button — a source run never renames `python.exe`. |
| **Test build** | Never updates itself; points you at the Releases page instead. |
| **Your build is newer** | `build ahead of GitHub`. No downgrade is ever offered. |
| **A pre-release is newest** | `pre-release vX.Y.Z exists — stable stays installed` — automatic checks stay on the stable channel. A **manual** check lists the recent releases and offers the newest pre-release too. |

**Apart from the DNS-over-HTTPS lookups your browsing needs, the only
network calls HookIP makes are:** the update check (including its
DNS-over-HTTPS fallback and, only when GitHub itself is unreachable, the
read-only public GitHub release relays named in the FAQ), a download you
clicked, and an error report you opted into. Browsing traffic goes only to
the site you asked for; everything else is loopback.

To upgrade by hand instead: download the new exe, close HookIP, replace the
old file. Details: **[docs/SETUP.md#updating](docs/SETUP.md#updating)**.

<br>

## Questions people actually ask

| Question | Answer |
|---|---|
| Do I need administrator rights? | No. HookIP is a standard-user app; nothing it does requires elevation. |
| Do I need Python installed? | No — the release exe carries its own runtime. Python is only for running from source. |
| Will it slow my connection down? | After the handshake it is a plain TCP relay. The overhead is a local hop, not a detour. |
| Does it hide my IP or encrypt me? | No. It defeats segment-by-segment SNI filtering, nothing more: stateful DPI or a NAT/antivirus scanner that reassembles TCP streams can still read the SNI. Your traffic was already TLS-encrypted; use a VPN for anonymity. |
| How do I go back to normal? | Press **Stop**, close HookIP, or use **↻ Restore internet**. Watchdogs restore your settings even if HookIP is killed. |
| Sites are still blocked? | Open **Diagnostics** and run the checks — they usually name the cause (DNS filter, antivirus HTTPS scanning, a dead route, Store-app isolation). Then see [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md). |

The long form lives in [`docs/FAQ.txt`](docs/FAQ.txt).

<br>

## Limitations

- **SNI-based blocking only.** It does not hide your IP, encrypt anything further, or change your DNS provider — deep packet inspection that looks at *content* is out of scope.
- **Segment-by-segment filters only.** The ClientHello split defeats filters that inspect one TCP segment at a time without reassembling the stream. Stateful DPI, a NAT, or an antivirus HTTPS scanner that reassembles TCP can still see the SNI; there is no setting in HookIP that defeats reassembly.
- **Not a malware or content filter.** It resolves around filtering resolvers *for privacy and anti-censorship*; if your network relies on DNS blocking for malware, enforce that at the endpoint.
- **Antivirus HTTPS scanning** (ESET, Kaspersky, …) can undo the fragmentation; disable its SSL scanning if sites stay blocked.
- **QUIC / HTTP-3** cannot be fragmented; browsers configured to use the system proxy fall back to TCP automatically, while apps that send UDP 443 directly bypass the proxy.
- **Windows services** (Store downloads, Windows Update) bypass the user proxy by design.
- **WinHTTP apps** (some games, launchers, updaters, Microsoft 365/Teams sign-in helpers) use the service-level proxy and ignore the per-user one; Diagnostics' **WinHTTP proxy** row and the Start log name a machine-wide WinHTTP proxy when one is set. `both` mode widens per-user WinINET coverage only.
- **Machine proxy policy.** If the PC is set to per-machine proxy settings (`ProxySettingsPerUser = 0`) or a policy PAC/proxy is applied, Windows ignores HookIP's per-user proxy for every app. HookIP detects and names it (log warning at Start, Diagnostics row, header pill shows bypassed) but cannot change it without admin.
- **Microsoft Store / UWP apps** that are AppContainer-sandboxed cannot reach loopback until an admin grants a one-time exemption; Diagnostics names the exact command as an *optional* step (full-trust desktop-bridge MSIX packages are not sandboxed and use the system proxy normally, so Diagnostics leaves them out).
- **Two built-in direct hosts.** `deepai.org` (and its subdomains) plus the desktop updater/download host `deepai-code-downloads.kmbaragona.workers.dev` — the AI app this was built with — are kept out of the tunnel so their long-lived API and download flows stay stable. Those hosts are online, but not DPI-protected. On a restricted network with an upstream proxy they are chained through the upstream like everything else, because direct connections are blocked there.
- **Firefox** must be set to *Use system proxy settings*.

<br>

## Project map

```text
HookIP/
├── hookip/              the application package (proxy, DoH, UI, tray, safety)
├── native/              optional native helpers (Rust crates + C++ reference) + test suites
├── packaging/           build scripts, version resource, server-side repair SQL
├── tests/               the battery (run_all.py) + its own network blocker
│   └── data/            fixture folders used by the uploader suite
├── docs/                FAQ, changelog, setup, troubleshooting, developer notes
├── assets/              Aero logos (published + test), button face sheets, screenshot, pinned CA certs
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

<sub>Built with Python's standard library only, plus small native helpers compiled from source (Rust, with C++ reference builds).</sub>
