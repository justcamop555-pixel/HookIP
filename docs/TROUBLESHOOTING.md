# Troubleshooting

Find your symptom, then read the fix. Every entry names **why** it happens, so
you can tell whether it applies to you.

If your question is not here, [`FAQ.txt`](FAQ.txt) has the long answers
(it is also bundled inside the app), and the **Diagnostics** tab runs the same
checks described below.

- [Nothing happens after Start](#nothing-happens-after-start)
- [Sites are still blocked](#sites-are-still-blocked)
- [Pages work in one browser but not another](#pages-work-in-one-browser-but-not-another)
- [Store and UWP apps](#store-and-uwp-apps)
- ["Please try again" / human-verification loops](#please-try-again--human-verification-loops)
- [Antivirus and HTTPS scanning](#antivirus-and-https-scanning)
- [SmartScreen and antivirus](#smartscreen-and-antivirus)
- [Internet is slow, or apps feel laggy](#internet-is-slow-or-apps-feel-laggy)
- [Internet does not come back after Stop](#internet-does-not-come-back-after-stop)
- [Internet dropped while HookIP was running](#internet-dropped-while-hookip-was-running)
- [After sleep or resume](#after-sleep-or-resume)
- [VPN problems](#vpn-problems)
- [Corporate / school / captive-portal networks](#corporate--school--captive-portal-networks)
- [Command-line tools ignore HookIP](#command-line-tools-ignore-hookip)
- [Windows ignores HookIP (machine proxy policy)](#windows-ignores-hookip-machine-proxy-policy)
- [Nearby games or launchers bypass it](#nearby-games-or-launchers-bypass-it)
- [Updates](#updates)
- [The window, the tray and the UI](#the-window-the-tray-and-the-ui)
- [Logs, settings and data](#logs-settings-and-data)
- [Anti-tamper warnings](#anti-tamper-warnings)

---

## Nothing happens after Start

**Cause:** the port is taken, a reserved-range block, or Windows policy.

**Fix:** open **Diagnostics → Port**, or look at the field next to the port
number in Settings. HookIP tells apart:

- **in use** — another program holds the port; press **Find free** (it picks a
  random free port from 9000–9899 first, then 10000–65000) or choose another
  number.
- **reserved** — Windows (Hyper-V, WSL, Docker, some VPN clients) reserved the
  range. Pick a port outside it.
- **taken by another program after start** — HookIP cannot move the running
  listener; it performs an emergency restore of your proxy settings and stops,
  then press **Start** again to bind a free port (its startup fallback picks a
  free port for that session). It does not identify the other program.

While HookIP is running, the port field probes the live port and tells you to
press Stop, then Start, to switch.

## Sites are still blocked

Work through these in order; each one is visible in **Diagnostics**:

1. **DNS is being filtered.** Run the DoH checks. If every resolver is blocked
   *by IP*, HookIP falls back to vote-gated plaintext DNS and warns you in the
   Activity log. Cisco Umbrella / OpenDNS block pages are detected and named.
2. **Antivirus is scanning HTTPS.** See
   [Antivirus and HTTPS scanning](#antivirus-and-https-scanning).
3. **The site is excluded.** Check **Settings → Excluded domains**. (While an
   upstream proxy is configured, exclusions are paused because DIRECT is
   blocked there.)
4. **A DPI filter learned HookIP's signature.** The adaptive retry escalates by
   itself after each kill; the Activity log names each host that was retried.
   Joining the *pre-release* channel is not required — the retry is automatic.
5. **The app does not use the Windows proxy** (see the next section).

## Pages work in one browser but not another

- **Firefox** keeps its own proxy setting. Use *Settings → General → Network
  Settings → Use system proxy settings*.
- **Apps that read the proxy at start-up** (some games and chat apps) need a
  restart after pressing Start.
- **Store / UWP apps** are sandboxed, see below.

## Store and UWP apps

Windows keeps packaged apps in an AppContainer that **cannot reach loopback by
design**. A Store app goes through HookIP only after an admin grants that
package a one-time loopback exemption:

```powershell
CheckNetIsolation LoopbackExempt -a -n=<package family name>
```

**Diagnostics → System** lists the packages that are already exempted, the
installed AppContainer apps that are not exempted with their exact command, and
says plainly when the non-exempted set is only Windows' own runtime packages.
Full-trust (desktop-bridge) MSIX packages — Teams, Claude, Codex, Notepad++,
Unity Hub and most modern Store apps — are not sandboxed: they reach loopback
and read the system proxy like any desktop app, so Diagnostics reads their
manifest and leaves them out of that warning.

HookIP itself never asks for elevation. If you cannot or do not want to run this
command, use the site in a browser or a desktop app instead — HookIP keeps
working normally.

## "Please try again" / human-verification loops

**Cause:** anti-bot engines (Arkose *press-and-hold*, hCaptcha, Cloudflare
Turnstile, reCAPTCHA) **fingerprint the TLS handshake**. A fragmented handshake
looks suspicious to them and they fail it in a loop.

**Fix:** nothing to do — HookIP opens the dedicated challenge engines (Arkose,
hCaptcha, Cloudflare challenges, reCAPTCHA) with an **unfragmented** handshake
first, always. The wider platform list (Roblox and its CDNs) opens unfragmented
on a fresh host, and once a fragmented strategy has worked for that host on
this network it opens that way with raw kept as fallback. If a network *blocks*
an unfragmented handshake, the fragmented fallback still runs.

Related FAQ answers: *"Why does Roblox (or another site) repeat 'Please try
again'?"*

## Antivirus and HTTPS scanning

Antivirus products with HTTPS/SSL scanning (ESET, Kaspersky, Avast, AVG,
Bitdefender and others) intercept the connection *after* HookIP fragments it,
which can reassemble the hostname and undo the whole trick. Stateful DPI
middleboxes and NAT gateways that reassemble TCP streams can do the same:
HookIP only defeats filters that inspect individual TCP segments.

**Fix:** either

- turn off only that product's **HTTPS/SSL scanning** (the rest of the
  protection stays on), or
- **exclude** `HookIP.exe` and the sites you need from its web shield.

Diagnostics names the antivirus it finds.

## SmartScreen and antivirus

`HookIP.exe` is **not code-signed**. SmartScreen therefore shows *"Windows
protected your PC"* on first launch regardless of the file's content.

- Choose **More info → Run anyway**.
- Verify the download against the release's `HookIP.exe.sha256`
  (`Get-FileHash .\HookIP.exe -Algorithm SHA256`). The `.sha256` asset is
  the authoritative digest; if a release note shows a different or
  shortened value, trust the asset.

**"Failed to load Python DLL ... python315.dll"** is not a missing Python
install. It means the antivirus removed or locked the runtime file from the
freshly unpacked one-file folder. Current builds unpack under
`%LOCALAPPDATA%\HookIP\rt\_MEIxxxx` (not `%TEMP%`), lock the live extraction
folder while HookIP or a watchdog runs, and sweep abandoned `_MEI*` folders
after 15 minutes. Allow `HookIP.exe` (and `%LOCALAPPDATA%\HookIP\rt` if your
product names the extracted DLL) in your antivirus, then start HookIP again.
After an update, the updater retries the new exe three times and automatically
rolls back to `HookIP.exe.old` (with a notification on the next launch) if it
still cannot start. The two native helper DLLs (`HookIPNative.dll` and
`HookIPCore.dll`) are separate and optional: if either is missing or blocked,
HookIP keeps working on its Python fallback. `HookIP.exe --native-check`
reports both DLLs and exits 0 only when the parser helper loaded.

Defender's ML heuristic once flagged it as `Behavior:Win32/Impact.A!ml` because
HookIP writes proxy registry keys and starts a watchdog process. Both are
legitimate and visible in this repository; a dispute was filed with Microsoft
and closed with **no positive detection**. If a detection appears again, update
Defender's definitions first:
<https://www.microsoft.com/en-us/wdsi/defenderupdates>.

## Internet is slow, or apps feel laggy

- After the handshake HookIP is a plain TCP relay; it is not a VPN, so it does
  not add a long detour. If everything feels slow, check
  **Settings → Upstream proxy**: a dead upstream makes every request wait for a
  timeout. Leave the field empty unless the network requires a proxy.
- **Dead upstream** handling: after three dead attempts HookIP tries a direct
  connection for 20 s at a time and re-probes. Turn *dead proxy → try direct*
  off only if you want to fail closed. An upstream URL containing credentials
  (`user:pass@host:port`) is treated as required and never fails over to
  direct; HookIP keeps trying it and logs one warning after it stops answering.
- **Slow UI** after hours of running (Activity log with thousands of lines):
  the log is capped per session; *Clear* it, or start a new session. The
  redraw budget is bounded by design — if the window genuinely freezes, attach
  the Diagnostics report to a bug report.
- **Hardware-aware profile:** HookIP lowers its own cadence on 2-core and
  low-RAM machines (physical cores, not SMT threads). That is intended.

## Internet does not come back after Stop

1. Press **↻ Restore internet**. It recognises its own stale entries from
   earlier sessions (port or token changed after a crash) and clears them.
2. Still stuck? Run `restore.cmd` by hand if it exists next to the exe or in
   `%LOCALAPPDATA%\HookIP` — it is the plaintext last resort. It is deleted as
   soon as any restore succeeds.
3. Check *Settings → Network & Internet → Proxy*. If *Use a proxy server* is on
   and points at `127.0.0.1:<port>`, turn it off. Nothing HookIP stores needs
   to stay on disk for this step.
4. The FAQ answers *"Does restore put back exactly the settings I had?"* — yes:
   absent keys are cleared, stored ones restore verbatim, unknown ones are never
   deleted.

**Why this is rare:** two watchdogs restore your settings immediately
(typically within milliseconds) when HookIP dies or is force-killed; when its
window freezes they probe it and restore within a second (with a ~40 s
heartbeat fallback if no window answers); drift repair notices anything that
takes the proxy away while HookIP runs; a `RunOnce` entry restores at the next
sign-in after a power loss; and a dedicated session-end handler covers
shutdown/logoff.

## Internet dropped while HookIP was running

- **Proxy drift self-heal:** HookIP re-verifies every ~15 s that the system
  proxy still points at it. A policy push, a VPN tool or another app that
  rewrote it is detected and repaired, with the reason in the log. A tool that
  keeps rewriting it meets a **repair brake** (3 repairs per 10 minutes, then
  one honest warning) instead of an endless fight.
- **Listener death:** if the proxy listener dies while Windows points at it,
  HookIP performs an **emergency restore** and says so.
- **"This PC has no working connection"** used to appear for several unrelated
  failures. Current versions name the real cause (refused local proxy, reset,
  TLS interception, truly dead route).

## After sleep or resume

A sleeping PC must not point at a dead listener, so HookIP restores the system
proxy before the machine sleeps and **starts protecting again when it wakes**
(*Settings → Start again after sleep*, on by default). A Stop you pressed
*while* the machine slept is respected — the auto-restart never undoes it.

The watchdog's waits are suspension-aware: closing the lid can never fire a
restore under the live app (the old "internet disconnects by itself" bug). A
wall-clock gap watcher catches a missed power broadcast.

## VPN problems

- HookIP recognizes **ten VPNs**. Three honesty levels: *confirmed up*,
  *confirmed installed and off*, and *running, state unknown*.
- With a **full-tunnel VPN**, HookIP's core trick is redundant — the app says
  so plainly. You can stop HookIP while the VPN is up.
- **Tailscale** is a mesh VPN: HookIP still does the real work unless an exit
  node is enabled.
- VPNs in **proxy mode** (for example WARP's local HTTP proxy) work with
  HookIP: put the VPN's proxy address in **Settings → Upstream proxy**.
- A VPN that starts or stops while HookIP runs is noticed within 30 seconds.

## Corporate / school / captive-portal networks

HookIP probes the network on every Start and re-checks on every network change
(Wi-Fi ↔ Ethernet mid-session). On a network with its own proxy it chains
through it and warns you in plain language. If that proxy is **down** (not
refusing) and needs no credentials, HookIP fails over to direct for 20 s at a
time instead of dying with it. A proxy URL containing credentials
(`user:pass@host:port`) is treated as required and never bypassed.

Because Windows keeps one global per-user proxy setting — which HookIP is
holding while it runs — HookIP re-runs detection from the pre-HookIP snapshot
in its backup (and picks up a foreign proxy written into the live setting), but
a brand-new network's manually configured proxy, or a previously detected one
that is now gone, cannot always be discovered mid-session. If sites fail right
after moving networks, clear or enter the proxy in **Settings → Upstream
proxy** and press Stop then Start. The local listener is on `127.0.0.1` and
does not need to move with the network.

A proxy that *refuses* (auth required, filtered) is respected — HookIP does not
try to route around a policy it cannot satisfy.

## Command-line tools ignore HookIP

git, curl, pip and npm read environment variables, not the Windows system
proxy. Turn on **Settings → CLI tools**; HookIP then sets `HTTP_PROXY` and
`HTTPS_PROXY` while it runs, never overwriting values another tool set, and
removes them on stop, exit and crash. Shells that were already open are named
in the log — open a new one to pick the variables up.

The composed `NO_PROXY` writes each named domain in both bare and
leading-dot form and converts trailing-star IPv4 ranges (`192.168.*`) to CIDR.
curl, Go, Node and requests (for IP-literal URLs) understand CIDR; CPython's
urllib `NO_PROXY` parser treats CIDR tokens literally (verified on CPython
3.15.2), so a Python CLI tool may still route an IP-literal private address
through HookIP. Single-label names from the network's ProxyOverride (such as
`corp`) are transferred as `NO_PROXY` suffixes too. Windows `<local>` has no
portable `NO_PROXY` form (a dot-only entry matches nothing and is not
emitted); add a specific intranet host to **Excluded domains** if a CLI tool
treats bare names literally, or if you exclude a `?` glob or a
non-`*.domain` `*` glob (NO_PROXY cannot express either, and HookIP warns at
Start). On a restricted network everything is chained through the upstream
proxy on purpose, so exclusions are paused.

## Windows ignores HookIP (machine proxy policy)

HookIP writes your **per-user** proxy
(`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`). Two
machine-level settings make Windows stop reading it, and a standard account
cannot change either:

- **"Make proxy settings per-machine (rather than per-user)"**
  (`ProxySettingsPerUser = 0`): Windows reads
  `HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings` for every
  user, so HookIP's manual/PAC values are never used — browsers go direct or
  to the machine proxy while HookIP's registry values still look perfect.
- **A policy proxy** (a policy `AutoConfigURL` PAC script, or a policy
  `ProxyEnable`/`ProxyServer`, under the Internet Settings policy key): a
  policy outranks the per-user proxy, so it wins over HookIP in every mode.

HookIP cannot repair either without admin — so it says so instead of showing
a green *Running*. The Activity log warns `BYPASSED BY A WINDOWS POLICY ...`
at Start (and again if the policy appears while HookIP is running), and
**Diagnostics → System** shows a **Machine proxy policy** row with the
effective value. What you can do: ask whoever manages the PC, or point an app
at `127.0.0.1:<HookIP's port>` in its own proxy setting.

## Nearby games or launchers bypass it

Some games and launchers use **WinHTTP**, which ignores the per-user proxy
HookIP sets, or are hit by a machine-wide WinHTTP proxy. Switching the
**Proxy mode** to `both` does **not** help them: `both` writes the manual
proxy *and* a PAC script, and both are still per-user WinINET settings that
WinHTTP never reads. What works instead:

- if the app has its own proxy field, point it at `127.0.0.1:<HookIP's port>`;
- otherwise an admin can point WinHTTP at HookIP (`netsh winhttp set proxy
  127.0.0.1:<port>`) or clear a stale machine-wide entry
  (`netsh winhttp reset proxy`) — a *diagnostic hint*, never a HookIP
  requirement.

Check **Diagnostics** — the **WinHTTP proxy** row names the machine-wide
value (and says when nothing is listening there) whenever one is set, the
Activity log warns at Start with the same value, and the **Coverage limits**
row lists what the Windows system proxy cannot reach (WinHTTP services,
Store/UWP apps without a loopback exemption, apps with their own proxy or
DNS, QUIC/UDP, VPNs).

## Updates

| Message | Meaning | What to do |
|---|---|---|
| *update available* | Newer release published | Click **⬇ Download**; a packaged build then installs itself after verification, while a source run gets **▶ Install now** |
| *up to date* | You are current | Nothing |
| *pre-release vX.Y.Z exists — stable stays installed* | The automatic check skips pre-releases | Nothing; a manual **Check for updates** offers a newer pre-release |
| *build ahead of GitHub* | A local build is newer than any tag | Nothing — no downgrade is offered |
| *update check failed — will retry* | The check could not reach GitHub | A failed check retries after 30 minutes (or press **Check for updates**); the label names HTTPS interception, a firewall block or the offline reason when known |
| checksum mismatch (toast/log; the file is deleted) | The download did not match its published hash | Try again; if it repeats, download manually from Releases |
| no checksum (toast/log; download refused) | No published digest could be obtained | Fails closed by design; try again or download manually from Releases |
| *install failed — …* (label) | The swap or the relaunch waiter failed | The old exe is restored when the swap failed; close any other copy / allow HookIP in your antivirus, then retry from the re-enabled button |
| new version started from Downloads | The exe folder is not writable (e.g. Program Files) | The old copy stays untouched and the shortcut still opens it; replace the old exe manually if you want one file |

TLS interception (a school or corporate firewall answering update requests with
its own certificate) is named as such instead of "offline".

**GitHub's API is blocked, or rate-limited (HTTP 403/429):** the check first
tries `github.com/<repo>/releases/latest` (separate infrastructure, no API
limit) and then a read-only public relay of the GitHub releases list. The
relay only names the version; the check never fetches a checksum, and neither
the exe nor its `.sha256` is downloaded until you click Download. Both asset
URLs always stay on `github.com`, so a broken or hostile relay cannot point
the installer at another file. A transient failure automatically retries
after 30 minutes.

## The window, the tray and the UI

- **X hides it.** Pressing X hides HookIP to the tray and keeps protecting.
  Exit through the tray menu, or turn off *Settings → Hide to tray on X*.
- **Can it be maximized?** Only if you allow it: *Settings → Window → Allow
  fullscreen / maximize* (off by default). Allowed also adds F11 and
  *View → Maximize*.
- **Window size is remembered**, including a maximized state, and clamped back
  on screen if a monitor disappeared.
- **Tooltips** fade in with a small drift; hovering a stat number keeps them.
- **Scrolling:** the wheel works anywhere over a page; **Shift** or **Alt**
  scrolls sideways; **Ctrl** is the fast step; **Esc** clears a selection.
- **Icon looks old after updating** — the new build carries its own icon; if
  Explorer cached the old one, sign out and back in.

## Logs, settings and data

See [SETUP.md#data-locations](SETUP.md#data-locations). Session logs and
settings are **DPAPI-encrypted**, so they cannot be read on another machine or
account. The on-screen Activity log is not encrypted while shown, but it is
never written in plaintext.

- **Retention:** 14 days by default; `0` keeps everything (with a file-count
  ceiling).
- **Portable mode:** create an empty file named `HookIP.portable` next to the
  exe.
- **Clearing the DNS cache:** *Diagnostics → Clear DNS cache* (it does not kill
  lookups in flight).

## Anti-tamper warnings

If a debugger is attached to **HookIP itself**, HookIP's own-process checks
(debugger present, remote debugger, debug port/object, debug flags) act as a
**hard block**: at startup it refuses to run, and while the proxy is running it
stops the proxy (restoring your internet) and refuses Start until HookIP is
restarted without the debugger. The reason is in the log, in a toast, and in
**Diagnostics → Anti-tamper**. `HOOKIP_ALLOW_DEBUG=1` is the explicit developer
opt-out for a deliberate debugging run.

A debugger on one of HookIP's **watchdog children** is advisory: it gets a
throttled log warning + toast, and the proxy keeps running. Known
reverse-engineering tool basenames (x64dbg/x32dbg, IDA, dnSpy, Cheat Engine,
Process Hacker/System Informer, Frida, Scylla, ProcDump and similar) spotted by
the Toolhelp process snapshot are also advisory — a name collision can warn
without changing behavior, and renaming a tool evades the name list.

These are **user-mode checks**. A kernel debugger, a renamed/injected tool, a
stealth plugin, or anything that patches/hooks the check APIs can evade them;
a live debugger can also read memory while it is attached (that is why the
own-process path stops the proxy rather than pretending to be safe). Static
image loads are invisible by nature, and a live attach is checked at startup
and on the 5 s anti-tamper tick (not instantly). A failed or still-pending
Toolhelp sweep is reported as **stale** (WARN with the reason) — never as a
green "no tools found".

---

*Still stuck? Open **[Diagnostics](SETUP.md#first-run) → Copy report** (it is
redacted) and file an issue with it: <https://github.com/justcamop555-pixel/HookIP/issues>.*
