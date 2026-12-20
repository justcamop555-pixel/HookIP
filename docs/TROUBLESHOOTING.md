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
- **taken by another program after start** — HookIP names the program and falls
  back to another port for that session instead of failing.

While HookIP is running, the port field probes the live port and tells you to
press Stop, then Start, to switch.

## Sites are still blocked

Work through these in order; each one is visible in **Diagnostics**:

1. **DNS is being filtered.** Run the DoH checks. If every resolver is blocked
   *by IP*, HookIP falls back to vote-gated plaintext DNS and warns you in the
   Activity log. Cisco Umbrella / OpenDNS block pages are detected and named.
2. **Antivirus is scanning HTTPS.** See
   [Antivirus and HTTPS scanning](#antivirus-and-https-scanning).
3. **The site is excluded.** Check **Settings → Excluded domains**.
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
installed ones that will bypass HookIP with their exact command, and says
plainly when the non-exempted set is only Windows' own runtime packages.

HookIP itself never asks for elevation. If you cannot or do not want to run this
command, use the site in a browser or a desktop app instead — HookIP keeps
working normally.

## "Please try again" / human-verification loops

**Cause:** anti-bot engines (Arkose *press-and-hold*, hCaptcha, Cloudflare
Turnstile, reCAPTCHA) **fingerprint the TLS handshake**. A fragmented handshake
looks suspicious to them and they fail it in a loop.

**Fix:** nothing to do — HookIP opens those hosts (Roblox and its CDNs,
Arkose, hCaptcha, Cloudflare challenges, reCAPTCHA) with an **unfragmented**
handshake first and keeps fragmentation as a fallback. If a network *blocks*
an unfragmented handshake, the fallback still runs.

Related FAQ answers: *"Why does Roblox (or another site) repeat 'Please try
again'?"*

## Antivirus and HTTPS scanning

Antivirus products with HTTPS/SSL scanning (ESET, Kaspersky, Avast, AVG,
Bitdefender and others) intercept the connection *after* HookIP fragments it,
which can reassemble the hostname and undo the whole trick.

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
  (`Get-FileHash .\HookIP.exe -Algorithm SHA256`).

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
  off only if you want to fail closed.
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

**Why this is rare:** two watchdogs restore your settings within milliseconds
of HookIP dying; a heartbeat catches a frozen-but-alive app; drift repair
notices anything that takes the proxy away while HookIP runs; a `RunOnce`
entry restores at the next sign-in after a power loss; and a dedicated
session-end handler covers shutdown/logoff.

## Internet dropped while HookIP was running

- **Proxy drift self-heal:** HookIP re-verifies every ~60 s that the system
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

HookIP probes the network on every Start and again on every network change
(Wi-Fi ↔ Ethernet mid-session). On a network with its own proxy it chains
through it and warns you in plain language. If that proxy is **down** (not
refusing), HookIP fails over to direct for 20 s at a time instead of dying with
it.

A proxy that *refuses* (auth required, filtered) is respected — HookIP does not
try to route around a policy it cannot satisfy.

## Command-line tools ignore HookIP

git, curl, pip and npm read environment variables, not the Windows system
proxy. Turn on **Settings → CLI tools**; HookIP then sets `HTTP_PROXY` and
`HTTPS_PROXY` while it runs, never overwriting values another tool set, and
removes them on stop, exit and crash. Shells that were already open are named
in the log — open a new one to pick the variables up.

## Nearby games or launchers bypass it

Some games and launchers use **WinHTTP**, which ignores the user proxy, or are
hit by a machine-wide WinHTTP proxy. Use **modern mode** (`both`) in Settings
to cover more apps, and check **Diagnostics** — it names a WinHTTP bypass
problem at start with the exact fix. The fix that changes WinHTTP machine-wide
needs admin; it is a *diagnostic hint*, not a HookIP requirement.

## Updates

| Message | Meaning | What to do |
|---|---|---|
| *update available* | Newer release published | **Download**, then **▶ Install now** |
| *up to date* | You are current | Nothing |
| *pre-release ignored* | Your channel skips pre-releases | Nothing |
| *build ahead of GitHub* | A local build is newer than any tag | Nothing — no downgrade is offered |
| *update check failed — will retry* | The check could not reach GitHub | A failed check retries after 30 minutes; a network change expedites it |
| *checksum mismatch* | The download did not match its published hash | It is deleted; try again |
| *download refused* | No checksum could be obtained | Fails closed by design; download manually from Releases |

TLS interception (a school or corporate firewall answering update requests with
its own certificate) is named as such instead of "offline".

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

If a debugger is attached to HookIP **or one of its watchdogs**, HookIP says so
in the log, in a toast, and in **Diagnostics → Anti-tamper**. Known
reverse-engineering toolchains (x64dbg/x32dbg, IDA, dnSpy, Cheat Engine,
Process Hacker) are spotted on the machine.

This is **warn-only** — it never changes how HookIP behaves, and it is not
aimed at you: it exists so a scoreboard-like tool cannot silently dump the
data-encryption key. WinDbg remains compatible for developers: a static image
load stays invisible by nature, and a live attach is reported within about a
second.

A failed sweep is reported as **stale** — never as a green "no tools found".

---

*Still stuck? Open **[Diagnostics](SETUP.md#first-run) → Copy report** (it is
redacted) and file an issue with it: <https://github.com/justcamop555-pixel/HookIP/issues>.*
