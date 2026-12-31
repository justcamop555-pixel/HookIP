<img src="../assets/hookip_256.png" width="112" alt="HookIP logo" align="right">

# HookIP — README.miuix

**A calm, safe way past the websites your network quietly breaks.**

<sub>No admin · No VPN · No driver · No install</sub>

<br>

**Read this if** you want the whole picture in one calm sitting, rather than a
one-screen pitch. The standard edition is [README.md](../README.md); this page
covers the same product with a longer tour, plain-language sections and a
card layout.

**Jump to:** [Download](https://github.com/justcamop555-pixel/HookIP/releases/latest) ·
[What it fixes](#-what-it-fixes) · [Three promises](#-three-promises) ·
[A tour of the window](#-a-tour-of-the-window) ·
[When something doesn't work](#-when-something-doesnt-work) ·
[The rest of the docs](#-the-rest-of-the-docs)

---

> ### One tap. That's it.
> Open HookIP, press **Start**. When you're done, press **Stop** — or just
> close it — and your internet goes back to exactly how it was.

This edition is written for people who want the whole picture without the
engineering lecture. If you want the short version, the
[main README](../README.md) is one screen. If you want the measurements, they
live in [CHANGELOG.md](CHANGELOG.md) and [`native/README.md`](../native/README.md).

<br>

## ◈ What it fixes

<div align="center">

| 🚧 Problem | 📖 In plain words | ✅ HookIP |
|:---|:---|:---|
| **Name filtering** | Some networks read the website name from your very first packet and drop the connection | The name is broken into many tiny pieces — nobody sees it whole |
| **Fake addresses** | Some networks answer your DNS with the address of a block page | Lookups go over **encrypted DNS**, straight to resolvers by address |
| **"Please try again" loops** | Sites with human checks can dislike split connections | Those sites get a normal handshake first, automatically |
| **Sites that die slowly** | One failed attempt can stop a site for the whole session | HookIP remembers what worked, backs off, and tries harder next time |

</div>

<br>

## ◈ Three promises

<div align="center">

| 🤝 | Promise | What it means for you |
|:---:|:---|:---|
| 🛡️ | **You can't get stuck offline** | Two watchdogs stand behind HookIP. Crash, freeze, force-kill, shutdown — your old settings come back anyway |
| 🔒 | **Your privacy is yours** | No certificate installed, no traffic decrypted, no third-party server. Logs are encrypted on disk |
| 🧭 | **It's honest** | It tells you what it *doesn't* do — a full-tunnel VPN already covers you, antivirus scanning can undo the trick, and it never claims more than it can prove |

</div>

<br>

## ◈ Getting it

**One line (PowerShell):**

```powershell
irm https://github.com/justcamop555-pixel/HookIP/releases/latest/download/install.ps1 | iex
```

**Or by hand:** download `HookIP.exe` and `HookIP.exe.sha256` from
[Releases](https://github.com/justcamop555-pixel/HookIP/releases/latest), check
the hash, run it.

```powershell
Get-FileHash .\HookIP.exe -Algorithm SHA256
```

> Windows may show a SmartScreen prompt once, because the app is not
> code-signed. Choose **More info → Run anyway**.

<br>

## ◈ A tour of the window

<div align="center">

<img src="../assets/screenshot.png" width="760" alt="HookIP main window">

</div>

<div align="center">

| Tab | What lives there |
|:---:|:---|
| **Dashboard** | Live connections, traffic graph, the sites using HookIP right now |
| **Activity log** | Everything that happened, colour-coded, searchable, scrollable, encrypted on disk |
| **Settings** | Port, fragment size, strategy, proxy mode, exclusions, start with Windows, updates |
| **Diagnostics** | One-click checks that *name* the problem instead of guessing |
| **FAQ** | The same [FAQ.txt](FAQ.txt) you can read here, searchable inside the app |

</div>

<br>

## ◈ Everyday tips

- **Tray:** press X and HookIP hides into the tray, still protecting. The tray menu can restore it, toggle it, or quit for real.
- **Rescue:** *↻ Restore internet* is always there — it works even after a crash or from a previous session.
- **Scroll:** the wheel works anywhere on a page; **Shift** or **Alt** scrolls sideways; **Esc** clears a selection.
- **Tooltips:** every button explains itself. Disabled ones explain *why* they are disabled.
- **Autostart:** optional, per-user, no admin — so your browser works before you even open HookIP.

<br>

## ◈ When something doesn't work

<div align="center">

| Situation | Try this |
|:---|:---|
| **Still blocked** | Diagnostics → run the checks. The report usually names the cause: a DNS filter, an antivirus scanner, a dead route |
| **A Store app ignores it** | Store apps are sandboxed from loopback. Diagnostics names the optional one-time command |
| **Antivirus complains** | HTTPS scanning can break the split. Disable its SSL scanning, or exclude HookIP |
| **Updates** | Settings → Maintenance → **Check for updates**, or the tray menu / header pill. A quiet check also runs at launch and repeats every 30 minutes while nothing is new, but it reads only release metadata (tag, pre-release flag, notes, asset names) — nothing downloads or installs until you press Download |
| **Starting over** | Press **Stop**, or **↻ Restore internet**. Nothing on your system is permanently changed |

</div>

More: [TROUBLESHOOTING.md](TROUBLESHOOTING.md) · [FAQ.txt](FAQ.txt)

<br>

## ◈ What it is not

- **Not a VPN.** It does not hide your IP or encrypt anything further — your TLS was already end-to-end encrypted.
- **Not a blocker.** It does not filter content or judge legality.
- **Not magic.** If your network inspects *content* rather than hostnames, or blocks the encrypted-DNS servers by IP, it can still win — HookIP will tell you.

<br>

## ◈ The rest of the docs

<div align="center">

| Document | Contents |
|:---|:---|
| [README.md](../README.md) | The standard, one-screen edition |
| [SETUP.md](SETUP.md) | Requirements, install, portable mode, building from source, project layout |
| [TROUBLESHOOTING.md](TROUBLESHOOTING.md) | Symptom → cause → fix |
| [FAQ.txt](FAQ.txt) | Long-form answers (also bundled in the app) |
| [CHANGELOG.md](CHANGELOG.md) | Every release, with the technical detail |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to run the tests, how releases are made |
| [../native/README.md](../native/README.md) | The native helper (Rust, with a C++ reference build), for developers |

</div>

<br>

---

<div align="center">

**MIT licensed.** Inspired by [SNIper](https://github.com/Reuzola/SNIper).
Use it in accordance with your local laws.

<sub>This is the MIUI-style edition of the HookIP README — see <a href="../README.md">README.md</a> for the standard one.</sub>

</div>
