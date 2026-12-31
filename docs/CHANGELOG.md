# Changelog

`HookIP` releases, newest first. Full release notes with the built
`HookIP.exe` + `HookIP.exe.sha256` live on the
[Releases](https://github.com/justcamop555-pixel/HookIP/releases) page; this file
keeps the engineering detail that used to live at the bottom of the README.

| Version | Date | One line |
|---|---|---|
| [v1.3.4](https://github.com/justcamop555-pixel/HookIP/releases/tag/v1.3.4) | 2026-12-30 | Stage-3 Rust helpers with Python fallbacks, fail-closed update guards, Aero redesign |
| [v1.3.3](https://github.com/justcamop555-pixel/HookIP/releases/tag/v1.3.3) | 2026-12-20 | Rust native helper, honest DNS verdicts, redraw and layout fixes, release assets complete |
| [v1.3.2](https://github.com/justcamop555-pixel/HookIP/releases/tag/v1.3.2) | 2026-12-16 | Bug reports fixed, English gate, ack-watch state fix |
| [v1.3.1](https://github.com/justcamop555-pixel/HookIP/releases/tag/v1.3.1) | 2026-12-14 | Bug reports reach the server again; the proxy is defended from the first millisecond |
| [v1.3](https://github.com/justcamop555-pixel/HookIP/releases/tag/v1.3) | 2026-12-12 | No focus outlines, wheel stays under the pointer, unselect without a button |
| [v1.2.22](https://github.com/justcamop555-pixel/HookIP/releases/tag/v1.2.22) | 2026-12-07 | Verification fallback, SNI-filter evidence, DNS/ACL and redraw fixes |
| [v1.2.21](https://github.com/justcamop555-pixel/HookIP/releases/tag/v1.2.21) | 2026-12-04 | Update safety, crash recovery, DoH ceiling, scaling fixes |
| [v1.2.20.150](https://github.com/justcamop555-pixel/HookIP/releases/tag/v1.2.20.150) | 2026-12-03 | Self-update icon correctness + audit fixes |
| [v1.2.20](https://github.com/justcamop555-pixel/HookIP/releases/tag/v1.2.20) | 2026-12-03 | Anti-tamper hardening, silent-bypass detection, GitHub-only update links |
| [v1.2.19](https://github.com/justcamop555-pixel/HookIP/releases/tag/v1.2.19) | 2026-12-01 | Shutdown/logoff restore, VPN awareness, sturdier DoH, exclusions |
| [v1.2.18](https://github.com/justcamop555-pixel/HookIP/releases/tag/v1.2.18) | 2026-11-30 | Hard SNI guarantee, silent toast click, physical-core profile |
| [v1.2.17](https://github.com/justcamop555-pixel/HookIP/releases/tag/v1.2.17) | 2026-11-30 | Split per-install key, length padding, dead-upstream failover |
| [v1.2.1](https://github.com/justcamop555-pixel/HookIP/releases/tag/v1.2.1) | 2026-11-29 | Paced adaptive retry, verified DNS verdicts, registry of ten VPNs |

Older entries: see the Releases page.

---

## v1.3.4 highlights

- **Windows 7 Aero-inspired redesign + generated artwork.** HookIP's flat
  dark UI is replaced by a light Aero glass theme (`hookip/theme.py`):
  cool blue window chrome, a white content surface tested for >= 4.5:1 text
  contrast, deep-blue glass dashboard stat cards, glossy Aero tab styling,
  pale-blue selection, and compact glossy button faces rendered at each
  widget's exact Tk pixel size (no fixed bitmaps to clip labels at any DPI).
  Every button face is a fully opaque square rectangle: rounded transparent
  corners used to expose the button's square `bg` behind the image, which
  looked like two stacked layers. The header sits directly on the window
  background (no inset lighter band behind the brand) so the round orb logo
  has no square panel behind it either.
  Every button kind (primary green, danger red, amber busy, pale glass) has
  normal/hover/pressed/disabled artwork; header Start/Stop/Starting/Restore
  keep their label-driven fit and white-on-saturated contrast. The consent
  card, preview window, tooltips and FAQ now use the same light palette.
  New hand-generated assets (`packaging/gen_aero_assets.py`, stdlib-only):
  glossy Aero orb logo with ring, arrow and green check badge in
  published blue and test orange — multi-size ICOs (16–256 px) plus PNG
  masters under `assets/` and `assets/aero/`, and a 20-face button sheet.
  Regression coverage lives in `tests/test_aero_theme.py`.
- **Rust migration stage 2: three more pure-logic modules.** New files
  `native/hookip_core/src/reach.rs`, `notify.rs` and `perf.rs` move the
  reachability verdict table, loopback/HTML helpers, toast XML/script
  builder and hardware-tier budget planner into the zero-dependency Rust
  core (35 exports, +7). ABI 1 is unchanged: the update and extension
  export groups are bound optionally in `hookip/rustcore.py`, so an older
  DLL still serves the original 24 exports and each public wrapper keeps
  its complete Python fallback. The reach wrapper probes the OS link
  state only when the Rust verdict actually depends on it, matching the
  Python path's laziness. Parity/dispatch coverage lives in
  `tests/test_rust_core.py`.
- **Rust migration stage 3: 27 more exports across proxy, firewall and
  diagnostic policy helpers.** New files `native/hookip_core/src/proxyrules.rs`
  (15 exports: domain normalization, loopback/catchall/host-suffix checks,
  shExpMatch, upstream target/validation/masking, Host header, link-local,
  IPv6-only, host:port parsing, absolute-URI split, authority validation,
  IP-literal detection), `fwblock.rs` (7 exports: firewall port scopes, rule
  scope/formatter, allow-cover predicate, profile/out-block matching, Python
  exe check, PowerShell quoting) and `diagpolicy.rs` (5 exports: self-report,
  blocking-status policy, safe context clipping, repeat keys, fixed English
  failure prose). `proxy.py`, `fwblock.py`, `diagupload.py` and `diagui.py`
  call the Rust helpers when present and keep the complete `_*_py` fallback
  next to every wrapper. The 27 exports bind as one optional ABI-1 group, so
  an older DLL still serves its 35 exports. Parity, Rust-served proof,
  raising-bridge/`HOOKIP_CORE=0` fallback and old-DLL coverage live in
  `tests/test_rust_stage3.py`; `packaging/build_exe.bat` verifies all 62 core
  symbols. Python keeps the Tk UI, Win32/registry calls, OS probes, sockets,
  stateful engines and fallback implementations.
- **Windows network-layer APIs (standard user, zero admin).**
  `GetNetworkConnectivityHint` (Windows 10 2004+) answers the two decisive
  states — InternetAccess -> FINE and ConstrainedInternetAccess -> CAPTIVE —
  in ~0.08 ms without spawning PowerShell + netsh (~1.1 s); older Windows
  or any API failure falls back to the detailed probe.
  `NotifyNetworkConnectivityHintChange` and `NotifyIpInterfaceChange`
  register a native watcher that wakes the network watch loop immediately
  on a change (the 15 s poll stays as the fallback); `CancelMibChangeNotify2`
  always runs from the closing thread, never inside a callback.
- **Fixed: connectivity enum scale was read as 0..3.** Live
  `Get-NetConnectionProfile` values are 0 Disconnected, 1 NoTraffic,
  2 Subnet, 3 LocalNetwork, 4 Internet. `LocalNetwork` (3) —
  "connected, no internet", the captive-portal state — was reported as
  FINE, and `Subnet` (2) was labelled as a portal. Now only 4 is FINE,
  3 is CAPTIVE, and 2 is NO_INTERNET.
- **IPv6-only networks are no longer called offline.**
  `GetBestInterfaceEx` with a public IPv6 destination backs up the
  IPv4-only route lookup in `winproxy.network_identity()` and
  `netif._ift_value()`, so the location watcher does not reset caches or
  log a false disconnect on an IPv6-only link.
- **IPv6 loopback listeners are detected.** `_loopback_port_bound()` reads
  both the IPv4 and IPv6 TCP listener tables (`GetExtendedTcpTable`), so a
  listener bound to `[::1]:<port>` is no longer reported as dead.
- **WinHTTP direct no longer spawns netsh.** `winhttp_proxy_string()` now
  uses the three-state `WinHttpGetDefaultProxyConfiguration` reader:
  "direct" returns None without starting `netsh winhttp show proxy`
  (localized text parsing is only the "unknown" fallback).
- **Fixed: split-DNS resolver check always returned False.**
  `Resolver._dns_server_is_local()` decoded the `FIXED_INFO` buffer as
  text and stopped at the HostName NUL, so it never saw a DNS address.
  Both readers now share one `FIXED_INFO.DnsServerList` struct walker; a
  public anycast UDP source is never treated as a local authority, so a
  bare silence is not cached as a negative.
- **Network changes invalidate the cached netblock verdict** (and the
  watcher wake does too), so a CAPTIVE/NO_INTERNET verdict cannot outlive
  the network it described.
- **IPv6 DNS servers were invisible.** `FIXED_INFO.DnsServerList` stores
  only `char[16]` IPv4 strings, so an IPv6-only / RDNSS / DHCPv6 resolver
  never reached `_system_dns_servers()` or `_dns_server_is_local()`.
  `GetAdaptersAddresses` now adds the DNS servers of UP adapters in both
  families (IPv4-mapped addresses normalized, the Windows placeholder
  `fec0:0:0:ffff::1-3` trio filtered out), and the split-DNS check also
  recognizes IPv6 link-local resolvers.
- **Route-only changes wake the network watcher.** `NotifyRouteChange2`
  was added beside `NotifyNetworkConnectivityHintChange` and
  `NotifyIpInterfaceChange`, so a VPN connect/disconnect that changes the
  default route without bringing an interface up or down no longer waits
  for the 15 s poll; all handles are still cancelled only from the
  closing thread.
- **Docs tell the truth about DPI reassembly and UDP.** README, FAQ and
  TROUBLESHOOTING now state that fragmentation defeats filters that
  inspect individual TCP segments, while stateful DPI, NAT, or an
  antivirus HTTPS scanner that reassembles the stream can still read the
  SNI; QUIC falls back to TCP only for apps/browsers that honor the
  system proxy, and SMHNR/DNS leak controls are admin policy, outside
  HookIP's zero-admin scope.
- **Tooltip geometry gate no longer trusts a desktop cursor that cannot
  move.** The geometry test now detects when another app holds the
  pointer (SetCursorPos succeeds but the cursor stays put) and bypasses
  only the hover-hit precondition for that measurement; the hover guard
  keeps its own checks.
- **Update download fail-closed checksum fix.** An empty or malformed cached
  digest (`_update_sha_pre = ""`) used to pass the `is not None` check,
  skipping the release-notes and download-time re-probe sources AND the final
  hash comparison, so the download could be installed unverified. Only a
  real 64-hex digest is accepted now, and a rejected/blank value falls
  through to the next source or refuses the download. Regression check in
  `tests/test_update.py`.
- **Frozen native DLL dependency search hardened.** `hookip/rustcore.py` and
  `hookip/native.py` register the PyInstaller extraction root and the
  process directory with `os.add_dll_directory` (handles kept open for the
  process) so `HookIPCore.dll` / `HookIPNative.dll` in `_MEIPASS\assets`
  resolve `VCRUNTIME140.dll` and the CRT DLLs in `_MEIPASS` explicitly
  instead of relying on the bootloader's DLL directory.
- **`--native-check` reports both shipped helper DLLs.** The launcher line
  now names the Rust core state (`core rust` or `core unavailable: ...`)
  beside the parser helper's verdict, so a release smoke test proves both
  `HookIPNative.dll` and `HookIPCore.dll` extracted and loaded.
- **Fixed stale helper load error.** `hookip/native.py` kept a failed
  earlier candidate's message as `load_error()` after a later candidate
  loaded successfully; a successful load now clears it.
- **Fixed misleading update log line.** The "github.com could not be
  reached directly ... one-click download is disabled" warning no longer
  appears for a normal API release that simply carries no usable
  exe+checksum pair (handled by its own truthful message); it is limited to
  a relay-named version with no derivable checksum.
- **Removed stray nested cargo build tree** (`native/hookip_core/native/...`,
  388 files / ~54 MB) and ignored that path in `.gitignore`.
- **Post-publish live checker survived a GitHub API 403 and stopped false
  passes.** When run with the Python engine (`HOOKIP_UPDATE_NATIVE=0`),
  `tests/check_update_live.py` fetched only `api.github.com` and exited 2 on
  the unauthenticated 60 req/h rate limit. It now follows the app worker's
  fallback order (github.com `releases/latest` redirect, then the public
  relays). It no longer fabricates a derived `.sha256` URL: a missing
  checksum asset fails, fallback URLs are probed for real reachability, the
  `.sha256` body must contain a valid 64-hex digest, `--expect-tag` must
  equal the local published version, and only `verdict: update` passes.
  Mocked regression coverage lives in `tests/test_release_guards.py`.
- **Update download guards fail closed.** A frozen download now refuses when
  the PE FileVersion is missing/unreadable, does not match the release tag,
  the expected tag is missing, or the PE architecture is unreadable or
  different from this machine; the old size/empty-value skips could have let a
  corrupt or mislabelled asset through. A test-only bypass seam keeps the
  tiny fake-payload tests isolated; functional coverage is in
  `tests/test_release_guards.py`.
- **Aero theme checks** (`tests/test_aero_theme.py`, 75 checks): palette
  hex/Tk validity, >= 4.5:1 contrast for every ink/surface pair, white text
  across the glossy saturated button faces (normal and hover), generated
  logo/ICO/button-sheet dimensions and byte parity with the runtime
  renderer, fully opaque square button faces, header-without-inset-band
  wiring, removal of the old dark literals, and real Tk skinning
  (footprint, hover/press/disabled states, text re-measure, compact header
  faces, amber Starting face).
- Battery: **7,235 checks in 84 suites** (run twice), types 9/9.

---

## v1.3.3 highlights

- **The native helper is built from Rust.** `native/hookip_native` is a
  zero-dependency cdylib crate (parser, the four planners, split copy, load
  mirror, frame shader, warm shade ring, spark frame, layout columns,
  self-test). The C++ file is kept as the reference implementation and the
  C++ suite drives the shipped Rust DLL across the same C ABI (39 exports).
  `tests/test_native_helpers.py` pins every export list in sync: the Rust and
  C++ sources, `native._API_MAP`, the build script's `.def` loop and the
  `dumpbin` manifest check (all 39 symbols).
- **Per-strategy handler routing with a Python fallback.** `hookip/nativeinfo.py`
  and `hookip/nativehandlers.py` route each strategy (`smart`, `chunk`, `random`,
  `coarse`) to its native or Python handler, validate every native plan for
  losslessness and the no-whole-hostname rule, and fall back to Python on any
  native error. A hostile-input probe over the whole routing surface raises
  nothing.
- **Three more native exports on the UI path.** Frame shader (`shades_fill`,
  `shade_at`, `shades_pack` and the warm shade ring), the throughput-graph frame
  (`spark_frame`, `spark_peak`) and the Diagnostics column fit (`layout_cols`),
  each with a byte-for-byte Python parity test (`test_native_shader.py`,
  `test_native_spark.py`, `test_layout_fit.py`).
- **Honest DNS verdicts.** One blocked DoH endpoint among five no longer turns
  the whole method into "unchecked": a method is trusted only when an endpoint
  actually answered, and a probe that never ran reads "skipped", never
  "trusted". Diagnostics also names the addresses an answer carried.
- **The sleep watcher stops guessing.** Input idleness no longer switches the
  proxy off after 30 s without a mouse move (that is not a sleep); the watcher
  reads the Windows sleep counter and the power broadcast instead. A
  present-but-empty `ProxyServer`/`ProxyOverride`/`AutoConfigURL` survives a
  restore (it is written after `ProxyEnable`, repeated, and measured 5/5 on this
  machine).
- **Faster, calmer launch.** `urllib.request` and `glob` load lazily; the splash
  keeps its minimum at 0.6 s (was 1.5 s) and queries the Windows setting that
  actually disables animations (0x1042, not 72); a remote session gets a static
  card. Legacy plaintext-log migration is bounded to 512 KB per call and drains
  over later calls instead of blocking the window for seconds.
- **Redraw and layout.** The graph updates its canvas items in place instead of
  deleting and recreating them every frame; the header reflow is deferred while
  a drag or resize is live and flushed when the gesture settles; scale and
  resolution combinations (15 checked) always fit the window between its minimum
  and maximum.
- **Launcher fix.** `--native-check` writes its verdict through a helper that
  detaches a broken stdout, so a closed console pipe no longer turns a GUI exe
  into a PyInstaller "Unhandled exception" dialog or exit code 120.
- **Release assets complete.** `install.ps1` and `FAQ.txt` are attached to the
  release together with `HookIP.exe` and `HookIP.exe.sha256`; the one-line
  installer URL in the README now resolves (the v1.3.2 release had no
  `install.ps1` asset and answered 404).
- **Docs checked against the build.** README suite and check counts updated
  (74 suites, 5,700+ checks), the "one C++ helper" wording and the `native/`
  layout entries now describe the Rust helper, the Restore internet glyph is
  ↻ everywhere (matching the button), the ARM64 claim no longer promises a
  published ARM64 exe, and the release procedure lists all four assets.
- **Test suites stay off the network and out of one machine's folder.**
  Running a UI suite directly (outside the battery's netblock) let the quiet
  launch update check reach GitHub for real - measured: `test_gesture_lag.py`
  connected to 140.82.112.5 and `test_app_logic.py` probed the DoH resolvers,
  and the update pill it set failed a header gate. The suites now stub the
  launch update check and the DoH trust probe. Seventeen suites also
  hard-coded the maintainer's `C:\Users\...\HookIP` checkout path in
  `sys.path` / `REPO`; they now resolve the repository from `__file__`, and
  `test_harness.py` fails on any suite that brings a user-profile path back.
- **Battery: 74 suites, 5,751 checks.** New suites: `test_layout_fit.py`,
  `test_native_helpers.py`, `test_native_shader.py`, `test_native_spark.py`,
  `test_display_units.py`, `test_launcher.py`, `test_sleep_truth.py`,
  `test_diag_details.py`, `test_run_record.py`.

## v1.3.2 highlights

- **Bug reports reach the server again.** The uploader sent its key twice, so
  Supabase evaluated every insert as the `authenticated` role that the repair
  SQL had revoked; the grants and the INSERT policy now cover both roles and
  the repair script verifies itself.
- **English-only gate.** The FAQ's double-encoded middle dot was fixed and the
  status bar's Greek sigma was replaced by the U+2211 summation symbol;
  `tests/test_english.py` scans every user-facing literal, FAQ and README.
- **Proxy/CONNECT correctness.** The watchdog shared the handler's state
  (`_ack_cross`), so "answer 502 when the upstream never came up" is live
  again instead of closing the client with zero bytes.

## v1.3.1 highlights

- **Every page answers the mouse wheel and the laptop trackpad.** The
  Settings exclusions box had no wheel handler at all: `_bind_pane_wheel`
  deliberately skips a "Text" (assuming Tk's own class binding scrolls
  it) while the app EMPTIES exactly that class binding to stop double
  scrolling - so a box with dozens of domains in three visible lines was
  reachable only by dragging its scrollbar (measured: pointer over the
  Text, six notches, view 0.000 -> 0.000). The Diagnostics report windows
  built their own Texts and had no wheel wiring either. Both fixed.
- **One notch is one step, not half a page.** A Canvas is scrolled in
  TENTHS OF ITS VIEWPORT, not pixels, so the 60 the code asked for moved
  ~346 px of a 923 px form - one notch jumped most of the page. Canvas
  scrolling (wheel and the scrollbar arrows alike) is now converted
  through the real scrollregion, one owner of the arithmetic. Tk's own
  `TCombobox`/`TSpinbox` class bindings are disarmed too, so a notch over
  the port dropdown no longer steps through its values as well.
- **The class-binding disarm is per Tk interpreter.** It was a
  process-wide flag, so a second interpreter kept Tk's `Text` binding and
  every notch moved ~1.9 extra lines on top of ours (4.86 instead of
  3.00); Tk also re-seeds a class's defaults when the first widget of that
  class appears, so the disarm now runs once the panes exist.
- **The dashboard no longer clips at the default window.** The stack
  requests 557 px in a 537 px page, so Top domains sat under the bottom
  edge with nothing to scroll it. The scroll canvas is no longer
  compact-only: it is always present, the inner frame still fills the
  viewport when the page fits, and the scrollbar hides itself until there
  is something to scroll.
- **Laptops at 125%/150% get the layout they need.** Compact mode was
  decided from the monitor's PHYSICAL height against a 720 px threshold,
  so a 1366x768 laptop (728 physical px, but only ~582/485 for Tk at the
  default 125/150% Windows scaling) was declared "not compact" and got
  the fixed stack. The rule now measures the space Tk actually paints in
  against the measured ~620 px requirement, so 1536x834 @125% keeps the
  normal dashboard while every clipped combination becomes compact.

- **"Update check failed - will retry" now retries.** The label (and the
  log line) had always promised an automatic retry, but no timer existed:
  every call site passed `manual=True`, so a check that failed while a
  dual-NIC laptop was switching between Ethernet and Wi-Fi stayed failed
  until the user pressed the button again. That is the reported "many
  users can't get new updates while they have good Wi-Fi and Ethernet".
  One check now runs at launch (6 s in, after the first paint), and only a
  FAILED check arms a 30-minute retry - a successful one arms nothing, so
  there is no polling.
- **A real network error is no longer disguised.** TLS interception (a
  school/corporate firewall answering with its own certificate) used to be
  an `OSError`, so it read "offline - will re-check later" on a working
  connection; it now names the interception. Any answer without release
  info used to say "private repo - works once public" - false for a public
  repo behind a captive portal; only an explicit 404 says that now.
- **A shorter tag is the same release.** `_ver_tuple` pads `v1.3` to
  `(1,3,0)`, so a `1.3.0` install compared itself against the published
  `v1.3` as NEWER and announced "build ahead of GitHub / not published
  yet" about a version that was published. Trailing zeros no longer decide
  that, and the checksum probes ask `_update_rule` instead of a second,
  inlined `_ver_key` comparison (on a `-dev` build that comparison
  reported an equal stable tag as not-newer and skipped the probe, so a
  rate-limited network could not reach a download).
- **The `-dev` channel was never reachable.** A class attribute
  hard-coded the STABLE repo and shadowed the module constant, so every
  `-dev` build checked the release channel and could silently "upgrade"
  to a stable tag.
- **"No answer" is not a captive portal.** The start-up probe warned
  "This network looks RESTRICTED or behind a captive portal" whenever it
  got no data at all - a transport failure dressed up as a network
  verdict. It now reports that as inconclusive.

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
- **The dashboard's empty hint stays below the column headers.** "No
  domains yet" was placed at a fraction of the whole tree, headings
  included, so on a short tree it printed straight through "Sent" and
  "Received". It is now anchored under the measured heading band, hidden
  when there is no room, and re-placed when the window is resized.
- **Error reports no longer wait an hour.** The uploader backed off
  exponentially up to 3600 s and *nothing* shortened that when the
  network came back, so a send that failed during a route change (a
  machine with Ethernet and Wi-Fi both connected) sat unsent on a
  perfectly good connection. The ceiling is now 5 minutes, a network
  change expedites the queue immediately, and the Settings row says so
  when the per-session cap is reached instead of promising a retry the
  cap prevents.
- **Sleep is not a Stop.** A suspend restores the system proxy (a
  sleeping PC must not point at a dead listener) but used to leave it
  stopped until you noticed. It now records the decision in the Activity
  log and **starts protecting again by itself when the PC wakes**
  (Settings → "Start again after sleep", default on). A Stop you make
  *while* it sleeps is still respected — the auto-restart never undoes
  your choice.
- **"This PC has no working connection" is no longer a catch-all.** That
  sentence was printed for a *refused local proxy*, a reset in flight and
  a TLS interception — on machines whose connection was perfect. The
  catch-all was the string `urlopen error`, which urllib prefixes to
  every transport failure. Every cause now gets its own sentence, and the
  wording only claims a dead link when the route really is dead.
  Someone else's `WinError 10061` also stopped being mistaken for
  `errno 10061`, and a Windows reset (`[WinError 10054]`) is recognised.
- **One transient failure no longer mutes reporting for the session.** The
  "stop trying" test looked for `403` anywhere in the error text, so a
  port number, a byte count or an unrelated WinError could silence the
  uploader until restart. Only a real `HTTP 401/403/404` or a missing
  table latches the session now; a rate limit, a 5xx or proxy auth keeps
  retrying.
- **Reports and updates ignore a dead proxy.** Both retry paths used
  `ProxyHandler({})`, which urllib documents as *"fall back to the
  environment and the registry"* — so the "direct" retry took the same
  dead port. The retry now opens the connection itself, which is also how
  HookIP can tell "the network is down" apart from "the proxy this PC
  points at is not answering" (measured: 2.6 s and `up to date` through a
  dead proxy that used to hang the label on "checking…").
- **The status bar always names your connection.** The Wi-Fi/Ethernet
  label was emitted only inside the "proxy is on" branch and was dropped
  below 900 px or whenever an upstream proxy was set — so most laptops
  (the default window is 820 px) never saw it. Every proxy state now
  carries it, the upstream note gives way instead, and a value that is
  not a link (`Other`, `Unknown`) is never printed.
- **Restore internet recognises its own fallback port.** The restore and
  the stale-pointer detector asked about the *configured* port only, so a
  session that bound a fallback port left Windows pointing at a dead
  listener after Stop (`ProxyEnable` stayed `1`) — the reported
  "didn't restore / unsuccessful restore to internet". Every port HookIP
  has owned this session is now accepted.
- **Docs:** the README carried the test count; it was replaced by this
  changelog when the docs were reorganized — the live count is in
  [README.md](../README.md#trust-it-by-running-it) and on each
  release page.

## v1.3 highlights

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
- **Docs (at the time):** the README's test badge and tree showed the real
  suite size (3634 checks in 23 suites, run twice before every publish).

## v1.2.22 highlights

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

## v1.2.21 highlights

- **Crash safety:** a failed listener shutdown still restores the system proxy; recovery-script values are quote/CRLF/percent-safe; atomic temp files include the PID so two processes cannot collide.
- **Updates:** downloaded exe FileVersion must match the tag and its PE architecture must match this machine; one shared update-decision rule and a post-publish live checker.
- **DoH / privacy:** response bodies cap at 65535 bytes; SNI-less IP-SAN validation preserved; silent DPI drops on human-verification hosts now fall through to fragmented retries.
- **UI:** confirmed 100/125/150% scaling, custom-scale compact fallback, and negative multi-monitor window positions.
- **Notifications:** race-free live-process cap and dedupe, XML-invalid surrogate stripping.
- **Diagnostics:** automatic local crash bundles plus a manual redacted INFO+ bundle; no network upload.

---

## Appendix: the Python + C++ core (v1.3.1 and earlier)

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
