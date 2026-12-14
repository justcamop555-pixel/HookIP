<div align="center">

<img src="assets/hookip_256.png" width="128" alt="HookIP logo">

# HookIP

**A modern, zero-install DPI/SNI bypass for Windows — no admin, no VPN, no drivers, no dependencies.**

![Release](https://img.shields.io/github/v/release/justcamop555-pixel/HookIP?style=flat-square&label=release)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2B-blue?style=flat-square)
![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square&logo=python&logoColor=white)
![Portable](https://img.shields.io/badge/portable-no%20install-blue?style=flat-square)
![Tests](https://img.shields.io/badge/tests-4549%20checks-brightgreen?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)

<img src="assets/screenshot.png" width="820" alt="HookIP main window — dashboard with live stats, VPN pill and one-click Start">

</div>

HookIP is a desktop app that gets past the two most common ways ISPs block websites:

1. **SNI filtering** — your browser sends the site's name in plain text in the very first
   packet of every HTTPS connection (the TLS *ClientHello*). HookIP **fragments that
   handshake** into tiny TCP segments so a DPI filter never sees the hostname in one piece.
2. **DNS poisoning** — ISPs hand out fake addresses for blocked domains. HookIP resolves
   names via **DNS-over-HTTPS** (Cloudflare, Google, AdGuard, ControlD, DNS.SB) over an
   **SNI-less, fragmented** TLS handshake of its own, with DNS-over-TCP, DNS-over-UDP and
   system-DNS fallbacks (vote-gated, so one spoofed answer can't win).

It runs entirely in user space: double-click, press **Start**, done. Press **Stop** (or
exit) and your original internet settings are restored instantly — with twin watchdogs,
heartbeat monitoring and a rescue button backing you up even if the app dies.

Inspired by [SNIper](https://github.com/Reuzola/SNIper) (MIT) — HookIP takes the same
no-admin, user-space idea and pushes it much further.

## ✨ What HookIP offers

| Feature | HookIP |
|---|---|
| ClientHello fragmentation | ✅ **3 strategies**: `smart` (splits exactly at the SNI hostname, randomized per connection), `chunk`, `random` — and a hard guarantee that **no single TCP segment ever carries the whole hostname**, even with a large fragment size, plus SNI parsing that accepts hostnames **not in the first name-list entry**. A **timeout-truncated ClientHello** can never leave the proxy unfragmented either: partial parsing recovers the SNI from the received bytes, and a record that can't be parsed at all goes out in random **1–3-byte emergency pieces** — and the guarantee's split point is **randomized**, never the same midpoint twice |
| Human-verification friendly | ✅ anti-bot challenges (Arkose **press-and-hold** — Roblox "Verify you're human", hCaptcha, Cloudflare Turnstile) **fingerprint the TLS handshake** and fail fragmented ones in a loop; HookIP opens those hosts (roblox.com, robloxlabs.com, setup.rbxcdn.com/rbxcdn.com/rbxstatic.com, robloxusercontent.com, arkoselabs.com, funcaptcha.com, hcaptcha.com, challenges.cloudflare.com, recaptcha.net/recaptcha.com) with an **unfragmented handshake first**, fragmented strategies kept as fallback for filtered networks |
| Adaptive retry on DPI kills | ✅ remembers every kill per host, **backs off and escalates** (stealthier 2-byte fragments after the first kill), starts *hot* hosts at maximum stealth, and gives a fully-killed host **one second round with the hardest split** before giving up. Every reconnect is paced — the escalating backoff covers the in-loop retries, the plain last resort *and* the second round, and a kill on the unfragmented handshake is recorded as DPI evidence too |
| DoH, SNI-less | ✅ **5 resolvers**, TLS validated by **IP SAN — no SNI sent at all** (a filter can't block DoH by name; every resolver and its alternate anycast IP is verified to carry IP SANs), latency-ordered rotating failover with a circuit breaker, a total deadline that cuts off a network dribbling response bytes forever (a stalled lookup can never hang a connection), and an HTTP-status check that names a middlebox's 403/505 instead of failing with a generic parse error; each resolver has an **alternate anycast IP** tried automatically when the firewall blocks the well-known one (Cisco-Umbrella-style networks block 1.1.1.1/8.8.8.8 but often leave the alternates open), and **DNS-filter block pages are detected** — a Cisco Umbrella/OpenDNS answer is refused with an honest "the network's DNS filter is blocking this" verdict instead of a cached fake address |
| Verified DNS verdicts | ✅ NXDOMAIN is a **vote, not a verdict** — one filtering resolver can't kill a domain; a trusted **NODATA verdict short-circuits the fallback chain (~10 s faster on empty domains)** and caches for 5 min; NXDOMAIN voting stops the moment two resolvers agree; plaintext fallbacks need corroboration; CNAME chains followed **order-independently** |
| VPN-aware | ✅ a **registry of ten VPNs** — Cloudflare WARP, WireGuard, Mullvad, Tailscale and Private Internet Access confirmed **by their own CLIs**, NordVPN, Proton VPN, ExpressVPN, Surfshark and OpenVPN reported as *running, state unknown* (never a guess); three honesty levels: confirmed up / installed-and-off / state unknown; a **30 s watcher notices the user switching a VPN on or off** (log + toast, the first probe is only a baseline); **installed-but-closed VPNs are found in the registry** (uninstall entries + service keys — a GUI that isn't running is still an installed VPN, shown in Diagnostics); **Tailscale is explained as a mesh VPN** (HookIP still does the real work unless an exit node is on) and an honest **why** pill says what HookIP adds while a full-tunnel VPN is up (nothing — and it admits it) |
| DNS cache | ✅ **TTL cache + negative caching + in-flight coalescing** (10 parallel browser connections cause one lookup, not ten) |
| Per-domain exclusions | ✅ wildcard list — bypassed in **every** proxy mode (Windows bypass list / PAC `DIRECT`), with **one verdict per pattern on all three sides** (tunnel, served PAC, Windows bypass list — the same junk filter, the same wildcard semantics); `.example.com` and `user@host`/pasted-URL patterns normalized everywhere, a too-long list **warns** that Windows truncates the manual bypass list (~2 KB; PAC has no limit) |
| DeepAI Code keep-online | ✅ `deepai.org` (web/API/auth/API2/downloads) and the desktop updater host are **always DIRECT** in the tunnel, PAC and Windows override — long-lived DeepAI API/download flows are not fragmented through the local proxy, so they stay up while DeepAI is running (those hosts are deliberately not DPI-protected) |
| Live dashboard | ✅ **connections, active, data up/down, failed, blocked + live traffic graph + top-domains table** |
| Site detection | ✅ **the dashboard names the SITE, not the IP**: a browser resolves the name itself and sends `CONNECT 93.184.216.34:443`, so the old code could only show that address — which every CDN edge changes and which no exclusion list matches. HookIP now reads the **SNI out of the ClientHello it already holds** (before a byte is dialed) and uses it as the site label for Top domains, per-byte accounting and the exclusion match, while every socket, DNS lookup and upstream CONNECT still uses the address the client actually asked for. Three edges of one site collapse into **one row**, and IDN names (`bücher.de`) are decoded as UTF-8 instead of being blanked |
| Windows display scaling | ✅ tested at **100%, 125% and 150%**; unsupported custom scales above 150% force the compact scroll layout so controls never clip, and a bad/NaN scale falls back to 100% instead of producing impossible geometry |
| Activity log | ✅ color-coded, importance filter **+ live 🔍 text find**, horizontal scroll (nothing clipped), **↓ latest** jump when you scroll up, crash records, per-session encrypted file |
| Diagnostics | ✅ **one-click checks**: system/antivirus, every DoH resolver, port availability (**reserved-range detection** — Hyper-V/WSL blocks are named as such), end-to-end tunnel test — with **Copy report** |
| FAQ tab | ✅ `FAQ.txt` is **shipped beside the exe and readable inside the app**: a fifth tab with every question, a **live search** (Esc clears it), **Copy all** to the clipboard and a link to the same file on GitHub — the tab, the shipped copy and the repository copy are one file, so an answer can never disagree with itself, and a missing file says so instead of failing |
| Mouse wheel | ✅ **one gesture on every long page**: wheel = up/down (anywhere over the page, not just on the text), **Shift** or **Alt** = left/right for wide lines and tables, **Ctrl** = 3x. Scrolling always beats auto-follow, so a live log can be read while it grows |
| Proxy modes | ✅ `manual` + self-served **PAC** + **`both`** (widest app coverage) + an optional **upstream proxy** (chain through the network's own proxy or a VPN's local HTTP proxy — scheme, credentials and IPv6 brackets accepted; typed credentials are kept verbatim, and an upstream pointing at HookIP's own port is refused with an explanation instead of chaining every connection into an infinite loop) |
| System tray | ✅ X hides to tray and keeps protecting; native tray menu (show/restore/start-stop/Check for updates/exit) with a live-port tooltip |
| Notifications | ✅ Windows toasts for start, stop, restore, crash-recovery — click a toast to bring HookIP up **quietly** (no 'already running' popup on top of the raised window); identical repeated toasts are **auto-coalesced**, informational ones **expire** from the Action Center, and the every-Start confirmation is **silent** (no sound) |
| Tooltips everywhere | ✅ every control explains itself — including disabled ones ("why can't I click this yet") and the tab headers — with a calm **fade+drift entrance** that still works over every inner widget (stat-card numbers included) |
| Filtering devices | ✅ **names the filter instead of pretending to beat it**: NextDNS / ControlD (their own resolver ranges) and Cisco Umbrella/OpenDNS (block-page range) are recognized **and named**, on-path rewrites (Cloudflare Gateway-style block pages, 0.0.0.0 sinkholes) are proven from the answers, Windows **NRPT policy rules** and the **system DoH policy** are reported, and an intercepted network never earns the *"the LAN resolver answered"* trust that would switch secure DNS off for a domain. The device's own resolver is read from Windows (so "the filter owns this device" can actually be said), and **one range is never two things**: ControlD's *filtering* ranges are refused as a LAN authority, while the plain resolver HookIP itself ships (`freedns.controld.com`) is not. GoGuardian / LightSpeed / Linewize / Securly are not identifiable by address — theirs is named by the block page, never by a guessed range |
| Trusted DNS methods | ✅ **a resolver that "stops or ignores" is named and refused**: Diagnostics proves, per METHOD, whether its answers can be trusted — every DoH endpoint, the public plaintext servers and Windows' own resolver are judged by their answers against a fresh authenticated DoH answer, so a block page, a 0.0.0.0 sinkhole, an HTTP 403, a certificate this machine cannot verify or "no answer at all" is named in words instead of being counted as reachable. A method is called untrusted only on proof (two disagreeing answers, or a block-page address) and the verdict is **enforced**: a proven rewritten plaintext wire has its answers refused rather than served or remembered as a DoH bypass |
| No stray outlines | ✅ keyboard focus is drawn **in the app's own accent**, never as Tk's default dotted **black** rectangle through the selected tab's blue label, and the tab padding leaves room for it — focusing a tab no longer wraps its label onto a second line and jogs the whole strip |
| Crash safety | ✅ encrypted registry backup, **TWO identical watchdog children** (killing one leaves the other), instant event-driven reaction, **heartbeat monitoring** (a frozen-but-alive app is detected ~40 s in), **sleep/resume-aware** (a suspended wait can never fire a restore under the live app), **proxy-drift self-heal** (if anything takes the system proxy while HookIP runs — a sleep/resume restore, a policy push, a manual change — it is detected within ~60 s and the full Start sequence re-applies it: backup, proxy, RunOnce, fresh watchdog twins), **shutdown/logoff restore** (Windows' WM_QUERYENDSESSION broadcast — invisible to the normal window close path — runs the real close sequence in the ~5 s shutdown window, so a reboot can never leave the machine pointed at a dead proxy), `RunOnce` restore, next-launch self-heal, emergency listener recovery, **plaintext recovery script fallback** (value-guarded cleanup included) when the encrypted backup can't be read, and a **WinHTTP bypass check** (a service-level proxy that makes some games/launchers skip HookIP is named at start, with the exact fix) |
| CLI-tool routing | ✅ optional: sets `HTTP_PROXY`/`HTTPS_PROXY` while running so git/curl/pip/npm (which ignore the system proxy) connect on restricted networks — never hijacks another tool's values, cleaned up on stop and after crashes |
| Self-updating | ✅ see **🔄 Updates** below — check, download, install — all in one click (manual-only, never unsolicited); **GitHub-only link trust** — update pages, download URLs and every redirect are pinned to https on GitHub's own domains; an untrusted redirect refuses the download instead of following it |
| Anti-debug / anti-tamper | ✅ a debugger attached to HookIP **or its watchdog twins** is named loudly (log + toast + Diagnostics), known RE toolchains (x64dbg/x32dbg/IDA/dnSpy/Cheat Engine/Process Hacker-class) are spotted on the machine, and a failed process sweep is reported as *stale* instead of a silent green 'no tools' |
| Hardware-aware | ✅ a performance profile derived from **physical** cores + RAM (connection budgets, DoH pools, cache caps, UI cadence) — a 2-core/4-thread Celeron stays smooth instead of being over-credited by its SMT count, a desktop gets full throttle |
| Data protection | ✅ logs and settings **DPAPI-encrypted** with a **split per-install key** (half in the registry, half in the data folder — individually useless), **length-padded blobs** (no size fingerprinting), **ACL-hardened** data folder *and* key registry, and an **anti-debug watch** (x64dbg-class tools can't silently dump the key) — a copied folder *or* a registry dump alone yields nothing |
| Portable, no install | ✅ pure stdlib — **zero pip dependencies**, runs on x64 & ARM64 |

## 🔄 Updates (manual-only, on your terms)

HookIP never phones home uninvited — **no startup check, no timers, no unsolicited
toasts**. Updating is a thing *you* do, in one click:

- Press **Check for updates** (Settings → Updates) or the tray-menu item. The result is
  stamped right there: "update available: vX.Y.Z", "up to date", "pre-release ignored"
  (unless you're on one), "build ahead of GitHub" (a locally built newer build never
  offers a downgrade) — with a "· checked HH:MM" stamp.
- **One-click download, checksum-verified** against the release's published `.sha256` —
  a mismatch deletes the file instead of leaving it for someone to run by mistake. If the
  checksum asset can't be fetched, the sha256 printed in the release notes is used; if no
  source can produce one, the download is **refused** (fails closed).
- **GitHub only** — update bytes and checksums come from GitHub via your proxy or
  direct; no third-party mirrors ever touch them.
- **▶ Install now** — a verified download turns the button into an installer: HookIP
  closes cleanly (proxy stopped, internet restored, settings saved), swaps itself in
  **under the same name in the same folder**, and starts the new version automatically.
  No hunting in Downloads, no "already running" fight, your shortcuts keep working.

## 🚀 v1.3.1 highlights

- **Bug reports actually reach the server again.** The uploader sent its
  key twice (as `apikey` and as a bearer token), so Supabase evaluated
  every insert as the `authenticated` role - which the repair SQL had
  revoked. Each report came back `42501 permission denied for table
  hookip_diagnostics` and was kept as "not sent". The grants now cover
  both roles, the INSERT policy names both, and the repair script
  verifies itself. Proven with a live insert (HTTP 201) from the built
  exe, and the marker row removed afterwards.
- **Windows proxy settings are defended from the first millisecond.**
  The registry starts pointing at HookIP before Start has finished
  (the update is staged across event-loop turns), but every guard - the
  kernel change-watch, the late-network re-apply and the drift repair -
  only ran once `running` was set at the very end. A policy or VPN tool
  rewriting the value in that window was never seen, and the log still
  said "System proxy configured". An explicit engaged latch now arms the
  watch the moment the write succeeds and is released when the restore
  begins. A regression suite (`test_engagement.py`) fails if the old
  `if not running: return` comes back.
- **The startup overlay names its stage.** The line that was supposed to
  say what Start is doing was written to a variable nothing painted, so
  the overlay showed a bare progress bar; it now repaints per stage.
- **Pinned-name checks no longer lose hosts.** A queue collected the
  names observed during a burst and then discarded them whenever the
  resolver answer arrived later than the rate limit - the pinned hosts
  were never re-checked. The resolver snapshot is now read back and
  merged, and the rate limit no longer applies to carried work.
- **The watchdog reads its parent correctly.** The parent handle is a
  real `HANDLE` (`None` on failure); a crash-restore path that could
  have spun on an invalid handle is now covered by a test.
- **Native helper report is honest.** `api_report()` answers from the
  export table (`GetProcAddress`) first and marks any byte-scan fallback
  as a heuristic, instead of reporting missing exports that are present.
- **Updater:** the checksum prefetch asked a second, subtly different
  version comparison; it now asks the one `_update_rule`, so a `-dev`
  local build still prefetches a newer stable release.
- **Docs:** the README test badge and tree show the real suite size
  (these 4549 checks in 53 suites, run twice before every publish).

## 🚀 v1.3 highlights

- **No more focus outlines around tabs or search boxes.** A box painted
  around a clicked/focused tab was reported three times, once per colour
  (Tk's black, then accent blue, then grey) - the outline itself was the
  bug. The `Notebook.focus` element is gone from the tab layout, so no
  colour or thickness can draw one. Measured on Tk 9.0.4: `layout()` on
  the base clam element silently no-ops, so the notebook uses a derived
  ring-free style (130 ring pixels before, 0 after). A focused search box
  no longer draws a new edge either, and the selected tab still reads by
  its accent label, raised relief and lighter fill.
- **Wheel scrolling keeps the cursor where it is.** Proven with real
  OS-level notches over the shipped exe: the pointer does not move
  (same position before, during and after a burst), one notch is one
  step, Shift/Alt go sideways and a burst clamps at both ends instead of
  running past them.
- **Scrollbars sit where a scrollbar belongs.** The log's bars are no
  longer packed (the vertical bar used to render as a stub beside the
  pane while the text ran underneath it - the "scrollbar floats in the
  middle" report). Both are placed from the text's bounding box and
  re-placed on every resize, measured at 700 / 836 / 1180 px widths: the
  bar ends exactly on the pane's right and bottom edges and the text
  stops 13 px short of it.
- **Unselect actually works.** After Select all, a plain click cannot
  drop a selection (Tk re-anchors it and always keeps one character
  selected), so the highlight looked permanent. Esc, Ctrl+Shift+A, the
  new **Unselect** button in the Activity log toolbar and *Copy all* now
  clear the selection and its painted mark together.
- **Docs:** the README's test badge and tree show the real suite size
  (these 3634 checks in 23 suites, run twice before every publish).

## 🚀 v1.2.22 highlights

- **Human-verification:** anti-bot challenge engines (Turnstile / hCaptcha /
  reCAPTCHA / Arkose) open with the unfragmented handshake even after a raw
  loss - a fragmented first flight is what loops their "try again" check.
- **DPI / SNI filtering:** fatal `handshake_failure` / `unrecognized_name`
  alerts from the SPLIT handshake are treated as filtering evidence, so the
  raw last resort and the adaptive round still run instead of a dead page.
- **TLS parser:** a zero-length `host_name` can no longer hang the Python
  parser or fabricate a split point from the next entry; C++ and Python
  agree on the empty sentinel.
- **DNS:** IDN and punycode share one cache key; a name-level NXDOMAIN is
  cleared by a working answer; dead alternate edges are dropped with the
  cache; forgeable plaintext answers are cached at most 60 s.
- **Data guard:** folder ACL hardening resets explicit ACEs first (an
  Everyone-read file survived the old inheritance-only reset) and verifies
  the result instead of assuming it.
- **UI:** no more "(Not Responding)" - the Activity log renders in bounded
  slices instead of one thousands-of-lines burst, the first paint never
  dumps the whole history, and a pane left editable by an interrupted
  render is restored on the next tick. One claimed dashboard timer, dirty
  flags that are actually cleared (the long-session redraw lag), deferred
  status-bar layout, and a real Start/Stop vs Restore geometry fix.
- **Restore is exact:** a proxy you kept disabled (server URL still
  stored) comes back exactly that way - absent keys are cleared, stored
  ones restored verbatim, and unknown ones are never deleted.
- **Ports / CLI:** a taken local port falls back instead of failing Start,
  and the fallback lasts only for that session - the next Start asks for
  your own configured port again. Already-open shells are named when CLI
  routing is armed.
- **Session log:** every line is still encrypted at rest, but a burst of
  entries is encrypted as one blob instead of one DPAPI call per line
  (measured 0.34 ms -> 0.03 ms per line on an RTX-class desktop). A
  connection burst no longer stalls the log writer; warn/error lines are
  never delayed, and a burst that ends mid-batch is flushed by the app's
  ordinary background tick.
- **Mouse wheel:** every long pane (Dashboard, Activity log, Settings,
  Diagnostics, FAQ) now answers one gesture rule - plain wheel
  up/down anywhere over the page, Shift/Alt left/right, Ctrl 3x - and
  the wheel binding Tk applies to every Text is taken over once, so a
  notch is one step instead of two. Dropdowns and text boxes included:
  Tk's own notch over them walks a dropdown's values and moves a text
  caret, which left the Settings form dead under its seven inputs - the
  wheel is claimed there and moves the page instead, while the control
  keeps its value and its focus. A scrollbar and the exclusions box keep
  their own wheel, so one notch never moves two things.
- **Error reports say when they fail.** A send that cannot reach the server
  used to be a log line only: the notification needed three *consecutive*
  failures and lived inside a status poll, so pressing **Send now** with the
  network gone produced nothing, twice. An explicit press is now announced
  on its first failure (background retries still wait out a blip), the
  message names the cause - a disconnected network, a timeout, a refusal,
  an intercepted HTTPS connection - and no longer repeats its own sentence.
  **Send now** also ends the doubling retry wait instead of queueing behind
  it. Proven offline with no sockets in `tests/test_diag_offline_toast.py`.
- **The reporting database is locked down and self-checking.** PostgreSQL
  grants EXECUTE on a new function to PUBLIC, so the key that ships inside
  the exe could call `hookip_purge_expired` - which deletes every detail
  row. All housekeeping functions are now revoked from the published key,
  and the deployment file's verification reports storage headroom, rows
  past retention, whether the scheduled rollup+purge actually succeeded
  recently, and whether the revoke held. Its column-default check also
  matched the wrong text (`interval '24 hours'` vs the rendered
  `'24:00:00'::interval`), so it reported a correct schema as broken.
- **Tooltips stay on the screen.** The placement clamp measured Tk's
  *virtual* desktop (every monitor joined, 1920×1080 here) instead of the
  real work area (1920×994), so a tip near the bottom edge was "clamped" to
  a position under the taskbar; a control whose own bottom was below the
  edge clamped it right back; and the fade's first frames were never
  clamped at all. Measured before → after with the same requests: worst
  bottom **1072 → 985** in a 994 px work area. A reused tip window also
  re-measures a changed text now, so a short tip replaced by a wrapped one
  no longer keeps its old height. Pinned by
  `tests/test_tooltip_geometry.py`, which fails against the old rule.
- **Sleep:** resuming drops pre-sleep DNS/strategy state, sends one silent
  toast, and a wall-clock gap watcher catches a missed power broadcast.
- **Idle cost:** the redraw and background passes now share one owner each
  (one pre-draw timer, one 150 ms/500 ms tick for both queues, one settle
  body for resize/move/present) and the log pump sleeps when nothing is
  queued instead of polling an empty queue four times a second. Measured
  on a 16-thread desktop: idle wake-ups fell from ~26/s to ~2/s and idle
  CPU from ~1.95 % to 0-0.8 % of one core (same machine, same build pair,
  measured back to back), and two false diagnostics were fixed
  along the way (an idle app reported "UI THREAD BLOCKED" every 3 s, and
  the per-frame heartbeat name shadowed its own timestamp).
- **Smoother launch animation:** the entrance fade and the dashboard-card
  bloom now run more, smaller frames paced by what the display actually
  delivers (`after(0)` instead of an idle callback that ran inside
  `update_idletasks()`, 8-14 ms steps, a frame-time check that stops
  piling up work on a slow compositor) with a safety net that can never
  leave the window transparent, plus 24 loading-art frames (was 14) whose
  progress bar steps evenly instead of jumping 10 % per frame.
- **Throughput graph (last 3 min):** the chart paints in every state - a
  stopped graph and an empty one explain themselves instead of staying
  blank - the readout names the window and the session total
  (`peak …/s · 3 min · Σ↓…`), the peak decays in TIME rather than per
  frame, traffic repaints at ~14 fps instead of 5, and every frame is one
  720-sample copy without Tk splines (a 180-point smooth line alone cost
  4 ms of layout per redraw).
- **Selection colour stays readable:** focused and unfocused selections
  share the same soft teal in the log, search, FAQ and exclusions panes
  (a Tk default used to recolour a copied line the moment the pane lost
  focus), and the colour is pinned where Tk 9 still honours
  `-inactiveselectbackground` (the `Entry` class no longer accepts it at
  all - asking for it raised "unknown option" and killed the log screen).
- **Settings form realigned:** both columns now share one row rhythm and
  finish on the same row (measured before: left ended 70 px above the
  right), so the full-width *Excluded domains* block sits where the
  columns end, and the whole form fits the smallest supported window
  instead of hiding its last rows behind a scroll. Toggles that were
  huddled in one cell got their own rows: *dead proxy → try direct*
  (on by default - a dead upstream is skipped for 20 s per request
  instead of killing the session) under the upstream field it belongs
  to, and a *Follow a moving proxy* row bound to a real, saved setting
  (it had no handler before).
- **Fullscreen is now your choice:** Settings → Window →
  *Allow fullscreen / maximize* (off by default). Locked is the old
  behavior - the maximize box is stripped so Win+Up, Aero-snap and a title
  double-click cannot maximize the window, and a frame that came up
  maximized at launch (the "the app enabled fullscreen by itself"
  report) is restored to its clamped size on every launch. Allowed adds
  the box back plus F11 fullscreen, View → Maximize (Alt+V or F10 opens
  the menu), View → Restore saved size, and a **maximized window is
  remembered as such** instead of reopening as a huge fixed window.

## 🚀 v1.2.21 highlights

- **Crash safety:** a failed listener shutdown still restores the system proxy; recovery-script values are quote/CRLF/percent-safe; atomic temp files include the PID so two processes cannot collide.
- **Updates:** downloaded exe FileVersion must match the tag and its PE architecture must match this machine; one shared update-decision rule and a post-publish live checker.
- **DoH / privacy:** response bodies cap at 65535 bytes; SNI-less IP-SAN validation preserved; silent DPI drops on human-verification hosts now fall through to fragmented retries.
- **UI:** confirmed 100/125/150% scaling, custom-scale compact fallback, and negative multi-monitor window positions.
- **Notifications:** race-free live-process cap and dedupe, XML-invalid surrogate stripping.
- **Diagnostics:** automatic local crash bundles plus a manual redacted INFO+ bundle; no network upload.

## 🧩 Python + C++ core

HookIP is a mixed Python/C++ app: the Tk UI, proxy server and policy layer are
Python; the hot ClientHello parser is also available as a small C++ DLL
(`native/hookip_native.cpp`). The Python parser remains the fallback, so a source
checkout or an ARM64 build still runs even without the native library.

- Native build: `packaging\build_native.bat` (MSVC x64, `/MT`).
- Native sources: `native/hookip_native.cpp`; C++ tests:
  `native/tests/test_native.cpp`; built runner:
  `native/build/test_native.exe`; Python bridge/parity:
  `tests/test_native.py` (in the normal 24-suite battery).
- The published x64 exe bundles `assets\HookIPNative.dll`; **Diagnostics →
  Native parser** shows whether C++ or Python is active, *why* each Python
  fallback happened (counted by kind) and how often a frozen plan was
  reused. Set `HOOKIP_NATIVE=0` to force the Python parser.
- **One planner for every strategy.** `hookip_plan_strategy` parses *and*
  plans smart, chunk, random and coarse in a single native call, with the
  same piece sizes and the same no-whole-hostname rule as the Python side
  (which re-validates every plan). Before it, `random` and `coarse` planned
  in Python on **every** connection even with a healthy DLL, and `chunk`
  sat behind `HOOKIP_NATIVE_FRAG=1` — and the branch that used it turned
  out to be a no-op (identical plans either way), so it was removed. A
  damaged planner is caught by the DLL's own self-test, which exercises
  all four strategies.
- **The helper is held to measured numbers.** The ctypes bridge was the
  cost, not the C++: plans are bulk-decoded and validated in one pass, and
  each worker thread seeds its split points from clock + thread id instead
  of an OS CSPRNG round trip. The planner allocates nothing per call.
- **Each strategy is planned on the side that actually measured faster.**
  A re-measurement over interleaved trials found the crossing (~1.1 µs)
  only pays for itself when the Python side is expensive per record:
  `random` is **2.0× faster in C++** (~50 Python `randint` calls per split
  replaced by one native call), while `chunk` (**1.8×**) and `coarse`
  (**2.0×**) are faster in Python. HookIP routes accordingly — native only
  where it wins — instead of sending every strategy through the DLL and
  silently losing on three of four. Planning in Python is the intended path
  for the rest, so Diagnostics does not report it as a fallback.
- **`smart` — the default strategy — now plans in C++.** It was kept in
  Python as "a tie", but a re-measurement (median of five interleaved
  rounds, on a 117-byte hello and a 6 KB padded one) shows the helper ahead
  by **~1.6 µs small / ~0.9 µs padded (~19 %)**, so the default connection
  path is faster. `chunk` and `coarse` are still measured as losing and
  stay in Python.
- **Every native plan proves itself before it reaches the socket.** The
  bridge checks that a plan is contiguous; `fragment()` additionally joins
  the pieces and compares them with the record the plan was built for, so a
  helper that returns plausible offsets into the wrong buffer can no longer
  put a malformed ClientHello on the wire — the Python planner takes over
  and Diagnostics records it (a *truncated plan* test guards this).
- **The plan cache keys on the CPU/RAM verdict too.** A cost-first plan
  built while the machine was hot used to be replayed as the ordinary
  scatter plan after it cooled down, and the reverse — freezing a scatter
  plan while idle and replaying it exactly when the cheap path exists to
  avoid it. The verdict is now part of the cache key.
- **Wrapped is not wired.** `api_report()` also lists the wrappers the
  running app never reaches (today: `parse_client_hello`, `plan_smart`,
  `fragment_chunk`, `split_copy`, which exist for the C++ self-test and
  the test binary). Diagnostics shows them as information, so a helper
  that is tested, correct and never called reads as exactly that instead
  of looking like an active feature.
- **Removed the dead `HOOKIP_NATIVE_FRAG` branch.** It could only run after
  the combined planner had *already* failed, and toggling the variable
  produced byte-identical plans (43 pieces either way) — it looked like a
  feature but did nothing.
- **Busy CPU/RAM now really changes the plan.** The app mirrors its own
  load verdict into the DLL; at level 2 the planner answers with a coarse
  cost-first plan and `tlsfrag` asks for it — it used to ask for nothing.
  That plan still splits the hostname: it previously handed DPI the whole
  SNI in one 93-byte segment *exactly while the machine was loaded*.


## 📦 Downloads
| Version | Download | Notes |
|---|---|---|
| **v1.3.1** | [`HookIP.exe`](https://github.com/justcamop555-pixel/HookIP/releases/latest) | portable, ~14 MB, no Python needed |
| v1.3 | [`HookIP.exe`](https://github.com/justcamop555-pixel/HookIP/releases/tag/v1.3) | previous release |

Every version lives under [**Releases**](https://github.com/justcamop555-pixel/HookIP/releases) —
each release ships its built `HookIP.exe`, a `HookIP.exe.sha256` checksum, the
`install.ps1` script and a changelog. The repository itself is source-only.
Once HookIP is installed it can **update itself from within** (see 🔄 Updates above) —
you only ever download the exe again if something goes badly wrong.

## ⚡ One-line install (PowerShell)

```powershell
irm https://github.com/justcamop555-pixel/HookIP/releases/latest/download/install.ps1 | iex
```

(or the classic form: `irm https://raw.githubusercontent.com/justcamop555-pixel/HookIP/main/install.ps1 | iex`)

Downloads the latest `HookIP.exe` to your Desktop and launches it. The installer enforces
TLS 1.2 (fixes Windows PowerShell 5.1 failures on older builds), prefers the GitHub CLI
when present, and falls back from the GitHub API to the release-redirect URL, so it works
on networks where one of those routes is blocked. Every download is SHA-256 verified
before launch; no login needed (the repo is public).

## 🚀 Usage

Double-click `HookIP.exe`, press **Start**. A Windows notification confirms you're
protected; Chrome, Steam, Discord, Spotify and most apps follow the Windows system proxy
automatically (restart Discord-like apps that read the proxy at startup).

- **X button** hides HookIP to the system tray — the proxy keeps running; the native tray
  menu restores the window, toggles the proxy, checks for updates or exits for real
- **↺ Restore internet** is the rescue button: it puts Windows back on your previous
  connection at any time (even after a crash, even from a previous session, even when
  the encrypted backup can't be read — it falls back to the plaintext recovery script)
- **⛓ VPN pill** appears when one of the ten known VPNs is detected — confirmed VPNs
  show their mode ("full tunnel", "mesh routing", "proxy mode (SOCKS5)"); a VPN seen
  running but unreadable shows *"running, state unknown"* and the tooltip stays
  conditional, never claiming protection it cannot see; a **30 s watcher** logs and
  toasts the moment you switch a VPN on or off (the first probe is only a baseline —
  no startup noise), and **Diagnostics lists VPNs installed on the machine even when
  they aren't running** (registry-based, so a closed GUI is still found)
- **⚙ Start with Windows** — optional per-user autostart (HKCU Run key, no admin) so
  HookIP is protecting before you open anything
- **Exit** always stops the proxy and restores your settings first

> The exe is not code-signed, so SmartScreen may ask about it on first launch —
> "More info → Run anyway".

### Run from source instead

```bat
python run_hookip.py
```

> Requires Python 3.9+ with tkinter (bundled with python.org installers). No other packages.

### Portable mode

Create an empty file named `HookIP.portable` next to `HookIP.exe` and all data
(settings, encrypted logs, the crash backup, `restore.cmd`) lives next to the exe
instead of `%LOCALAPPDATA%\HookIP` — USB-stick use where the data travels with the
stick. Opt-in via the marker so existing installs never silently move their data.
See `FAQ.txt` for the caveats (removal while running, machine-bound encryption key).

### Rebuild the exe yourself

Run `packaging\build_exe.bat` — PyInstaller bundles everything into a single portable
binary (with the logo as its icon). `__build_id__` in `hookip/__init__.py` marks
unpublished builds so the updater never offers a downgrade for them.

Two visual variants, so a local build can never be mistaken for the published one:

- `packaging\build_exe.bat` — the **published** build: blue icon, `HookIP_<arch>.exe`.
- `packaging\build_exe.bat test` — the **local test** build: orange icon,
  `HookIP-Test_<arch>.exe`, a `· TEST` marker in the window/tray titles and an orange
  header logo. Keep it on your machine; do not upload it as a release.
- Adding `fast` (`build_exe.bat test fast`) skips `--clean` and the pip check for an
  incremental developer build (seconds instead of a full re-analysis), and every
  build kills its own running target exe first so a running instance can't block
  the output. The version resource is generated from `hookip.__version__` every
  build (`packaging\gen_version_info.py`) — the checked-in `version_info.txt` is
  only a template and can never go stale. Exits non-zero when no exe was produced.

### Project layout

```
HookIP/
├── HookIP.exe              ← the runnable build (only on machines that built it)
├── run_hookip.py           ← entry point (source)
├── hookip/                 ← the application package (proxy, DoH, UI, tray, …)
├── tests/                  ← 3634 self-contained checks — `python tests/run_all.py`
├── assets/                 ← logos (published blue + test orange, .ico + PNG sizes), screenshot
├── packaging/              ← PyInstaller build script + version info
├── install.ps1             ← one-line installer (also attached to each release)
├── LICENSE                 ← MIT
└── README.md
```

## 🔧 Settings

| Setting | Default | What it does |
|---|:---:|---|
| Local port | `8890` | Port the proxy listens on — live availability probe beside the field (works while running too: "free — press Stop, then Start to switch"), reserved-range and in-use errors told apart. **Find free** fills the field with a **random** free port from the classic 9000–9899 band (a wider range only if that band is exhausted) — every click is a new pick, never the number already in the field, and Windows-reserved or in-use numbers are skipped. All of these verdicts — the field, Find free and Start's own bind — come from one probe, so they can never disagree. An app configured with the `[::1]` loopback literal is *not* HookIP (the port number is per address family); the field says so when that twin is taken. A program that grabs the port before Start is left alone but named, and Start falls back to another port for the session |
| Fragment size | `2` | Bytes per TCP segment while splitting the ClientHello (1–255; 2 is stealthiest). After a DPI kill the adaptive retry goes *at least* this small automatically |
| Strategy | `smart` | `smart` = split at the SNI hostname · `chunk` = uniform pieces · `random` = randomized desync. Failed hosts remember what worked |
| System proxy mode | `manual` | `pac` serves a PAC file · **`both`** sets manual + PAC together for the widest app coverage |
| CLI tools | off | While HookIP runs, also sets the user environment variables `HTTP_PROXY`/`HTTPS_PROXY` (`127.0.0.1:<port>`) so command-line tools that **ignore the Windows system proxy** — git, curl, pip, npm — connect on restricted networks instead of refusing. Affects processes started after the change. Never overwrites values set by another tool, and the entries are removed again on Stop / exit / crash (a stale entry is never left behind) |
| Upstream proxy | *(empty)* | Optional chain target: `host:port` or `http://user:pass@host:port` (scheme, credentials and `[::1]` brackets all accepted **and kept exactly as typed**; HTTP CONNECT only — SOCKS is not spoken; `127.0.0.1:<this port>` is refused — that would chain every connection into HookIP itself). For VPN **proxy mode** (e.g. WARP's `127.0.0.1:40000`) or restricted networks that force their own proxy. Leave empty with a full-tunnel VPN |
| Dead proxy → try direct | on | Dead-upstream adaptation: when the network's own proxy cannot be reached (3 dead attempts in a row), skip it and connect directly for 20 s per request until it answers again — the outage stops killing the whole session. A proxy that *refuses* (auth/filter) never triggers this: it is alive, and a restricted network still requires it. Off = fail closed (never route around the upstream) |
| Secure DNS | on | DNS-over-HTTPS with SNI-less fragmented TLS + failover; off = system DNS |
| Excluded domains | `localhost`, … | Sites that skip HookIP completely, in every mode (banking apps etc.). Accepts wildcards and pasted URLs |
| Window size & position | remembered | The main window's geometry is saved on close and restored on launch — garbage or off-screen values fall back to the default (an invisible window can't be dragged back) |
| Start with Windows | off | Per-user autostart via the HKCU Run key (no admin). The checkbox stays honest across external edits and permission failures |
| Verbose log | off | Debug-level detail in the on-screen log (the log file always keeps it) |
| Remember settings | on | Persists everything to `%LOCALAPPDATA%\HookIP\settings.json` |
| Log retention | 14 days | Session logs older than this are purged; `0` = keep forever (config file) |
| Hide to tray on X | on | X hides to the tray with the proxy running; off = X really exits |

## Data protection (anti-theft guard)

HookIP encrypts everything it writes to disk, because its log files are effectively a
browsing history and `settings.json` is a list of bypassed sites — exactly what
folder-scanning malware harvests:

- **Session logs are DPAPI-encrypted line-by-line** (`.hlog` files). A log file copied
  off the machine is opaque base64 blobs — no domains, no verdicts, nothing to grep.
- **`settings.json` is encrypted whole.** Old plaintext files are honored once and
  re-encrypted on the next save; old-format log lines are upgraded to the per-install
  key automatically.
- **The key is per-install AND split (v3 storage)** — the 32-byte secret never exists
  in one place at rest: half A sits DPAPI-wrapped in the registry (`HKCU\Software\HookIP`),
  half B DPAPI-wrapped next to the data (`keystore3.bin`), plus a DPAPI-wrapped full-key
  recovery fallback in the registry. A bulk copy of the folder alone decrypts to nothing;
  a registry dump alone yields wrapped blobs that don't combine. Recovering the key
  requires both locations *and* HookIP-specific recombination — the pre-upgrade plaintext
  registry value is overwritten (blocked) on first run, and every file written by older
  versions stays readable (the key bytes never changed, only the storage).
- **Length padding defeats size fingerprinting**: every new blob pads the plaintext with
  1–64 random bytes before encryption, so a stolen log's *sizes* no longer correlate with
  the hostnames inside.
- **The key never rests whole in memory either** — it is stored as two XOR halves and the
  whole key exists only in a throwaway buffer that is zeroed after each encryption call,
  so a memory dump finds no single buffer holding it.
- **Both storage locations are ACL-hardened**: the data folder *and* the key registry are
  locked to your account + SYSTEM — other (non-admin) accounts get nothing. A debugger or
  RE tool attached to HookIP (x32dbg/x64dbg-class) is **detected and loudly warned about**
  (log + tray toast + Diagnostics → Anti-tamper) — it can never silently dump the key.

Honest limits: nothing a user-space app can do stops determined malware running *as your
own account* with access to your registry — that is your antivirus's job. The registry
fallback unwraps with standard DPAPI, so a targeted tool that dumps the registry *and*
decodes the wrapper can still recover the key; folder-only theft stays defeated. This
guard defeats bulk folder-theft, cross-account snooping, offline DPAPI-dump toolchains
and reading the stolen files anywhere else. Status is shown in **Diagnostics → System →
Data protection** and **Anti-tamper**.

## 🩺 If something stops working

- **Microsoft Store / UWP apps**: Windows keeps packaged apps in an AppContainer that cannot
  reach a loopback address at all, so a Store app only goes through HookIP after an admin grants
  that package a one-time loopback exemption (`CheckNetIsolation LoopbackExempt -a
  -n=<package family name>`), which then persists across sessions. HookIP never asks for
  elevation; instead **Diagnostics → System** names the packages that *are* exempted, the
  installed ones that will bypass it (with the exact command), and says plainly when the
  non-exempted set is only Windows' own runtime packages — no invented alarm. Full answer in
  the FAQ: "Can a Microsoft Store (UWP) app go through HookIP?"
- **Restricted / captive-portal Wi-Fi**: HookIP probes the network on every Start **and again on
  every network change** (Wi-Fi ↔ Ethernet mid-session re-detects the new network's own proxy
  without a manual Stop/Start), chains through the network's own proxy when it must, and warns
  you in plain language. If that network proxy is DOWN (not refusing), HookIP doesn't die with
  it: after three dead attempts it **fails over to direct for 20 s at a time** until the proxy
  answers again (toggle: *dead proxy → try direct*). Command-line tools that ignore the system
  proxy are covered by the optional **CLI tools** setting (see the table above)
- **Sites still blocked?** The Diagnostics tab pinpoints it: DNS (resolver failover),
  antivirus HTTPS scanning (see below), or a dead endpoint — the Blocked counter counts
  genuinely dead/blocked domains so they don't look like failures
- **Filter fighting back?** Adaptive retry escalates on its own: paced backoff between
  killed attempts, stealthier fragments after each kill, a hot-start for recently killed
  hosts, and a second round with the hardest split — all logged in plain language
- **Flaky site that sometimes works?** A host that tunneled successfully before gets one
  automatic extra round when the endpoint is *flapping* — and the first success after any
  failure clears the single-attempt cap instantly

## 🛡️ Safety guarantees

- Original proxy settings are **saved to disk + registry backup** before anything changes.
- **Two identical watchdog processes** restore them within ~0.01 s of HookIP dying
  (event-driven, not polling); killing one watchdog leaves the other.
- A **heartbeat** runs while the app is alive: a frozen (but not dead) HookIP is detected
  and its restore performed ~40 s later, with an explanatory toast — and the crash is
  recorded in the next session's log. An unresponsive-but-recoverable app is *not*
  reported as crashed.
- **Sleep is not a crash.** The watchdog's waits are suspension-aware: closing the lid
  (modern standby consumes wait timeouts as wall-clock time) can never fire a restore
  under the live app — the old behavior that made internet "disconnect by itself" and
  come back only after a manual restart.
- **Drift self-heal:** while HookIP runs, it re-verifies every ~60 s that the system
proxy still points at it; anything that took it away (a sleep/resume restore, a policy
push, another tool) is detected and repaired with the exact reason named — the healthy
watchdog twins are kept when the backup still exists (a blind re-arm leaves a gap with
no crash protection), a deleted recovery script is **rebuilt from the encrypted backup**,
and a tool that keeps rewriting the proxy every minute meets a repair brake (3 repairs
per 10 minutes, then an honest pause warning) instead of an endless fight.
- **Windows shutdown and logoff are covered too.** The session-end broadcast (WM_QUERYENDSESSION) never reaches a Tk window; a dedicated hidden window on its own thread receives it and runs the full close sequence — proxy restored before the machine powers off, no dead `127.0.0.1:<port>` until the next run.
- A `RunOnce` entry restores them at next sign-in after a power loss, even if HookIP was deleted.
- **Honest trade-off:** the encrypted proxy backup hides your original settings (internal hostnames,
  credentials), but the last-resort recovery script (`restore.cmd`) must be **plaintext** — `reg.exe`
  has to read it after a crash with no DPAPI key available. It therefore sits on disk with your
  original `ProxyOverride`/PAC URL visible (credentials are stripped; it names internal hosts only
  if your original settings did). It is deleted as soon as any restore succeeds.
- **Stop / exit** restores immediately; the next launch also self-heals leftovers; the
  rescue button recognizes stale entries from **previous sessions** (port/token changed
  after a crash) and clears them.
- If the proxy listener dies while Windows still points at it, HookIP performs an
  **emergency restore** and tells you what happened.
- While running, Windows proxy settings show `127.0.0.1:<port>` — that is HookIP. Task
  Manager may show two extra small `HookIP.exe` (or `python`) rows — those are the watchdogs.

## 🚧 Limitations

HookIP only defeats SNI-based filtering; it does not encrypt traffic or hide your IP.
**DeepAI Code's own hosts are always direct** (see the feature table) because its long-lived
API/download flows were interrupted by the fragmented proxy; that service is online but not
DPI-protected by HookIP.
(that is a VPN's job — and while a full-tunnel VPN is up, HookIP's core trick is
redundant, which the app tells you honestly; with a mesh VPN like Tailscale it keeps
doing the real work unless an exit node is on). Firefox must be set to *Use system
proxy settings*. Antivirus HTTPS scanning (ESET, Kaspersky…) can undo the fragmentation —
disable its SSL scanning if sites stay blocked. QUIC/HTTP-3 can't be fragmented, but
browsers fall back to TCP automatically. Windows services (Store downloads, Windows
Update) bypass the user proxy by design. An on-path filter can still block the DoH
resolvers **by IP** — HookIP then falls back to vote-gated plaintext DNS and the activity
log warns you when that happens. HookIP does **not** assess content legality or domain
reputation, and it is **not a malware/content filter**. It deliberately resolves around a DNS
filtering resolver for privacy/anti-censorship; if your network relies on DNS blocking for
malware, enforce that at the endpoint/DNS policy layer. The raw-first list is limited to
challenge and first-party platform compatibility — **no site-specific streaming, piracy, or
malware allowlist** is added.

## 🛡️ Antivirus false positive — resolved

Windows Defender's ML heuristic once flagged `HookIP.exe` (`Behavior:Win32/Impact.A!ml`)
because it changes proxy registry keys and runs a watchdog process — all legitimate,
source-visible behavior (see the code in this repo). A false-positive dispute was filed
with Microsoft and **closed with no positive detection** after signature updates; current
Defender versions scan every HookIP release clean.

- If your machine ever reports it: **update Windows Security definitions first**
  (<https://www.microsoft.com/en-us/wdsi/defenderupdates>) — that clears it.
- You can verify against the source in this repo and check the published `HookIP.exe.sha256`.

## 📜 Disclaimer

Published for educational and personal use, to help access content that is legally
available to you but blocked by ISP-level filtering. Use it in accordance with your local
laws. HookIP does not encrypt traffic or provide anonymity — your existing TLS encryption
stays intact end-to-end.

<sub>MIT License. Built with Python's standard library only.</sub>
