#requires -version 5.1
<#
.SYNOPSIS
    HookIP one-line installer. Downloads the latest HookIP.exe release and launches it.

.EXAMPLE
    irm https://github.com/justcamop555-pixel/HookIP/releases/latest/download/install.ps1 | iex
    (served as a release asset - works even where raw.githubusercontent.com is blocked)

.EXAMPLE
    irm https://raw.githubusercontent.com/justcamop555-pixel/HookIP/main/install.ps1 | iex

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File install.ps1
#>
param(
    [string]$Destination = [Environment]::GetFolderPath("Desktop"),
    [switch]$NoLaunch
)
# irm | iex runs IN THE CALLER'S SESSION: the old unconditional
# "Stop" made every later command in that window terminating. Save
# it here and restore it at the end (and on a throw).
$__prevEAP = $ErrorActionPreference
$ErrorActionPreference = "Stop"
# Windows PowerShell 5.1 on older builds negotiates TLS 1.0 by default and
# api.github.com refuses it - this is THE most common 'one-liner fails' cause
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
$repo = "justcamop555-pixel/HookIP"
$UA = "HookIP-installer"
# UPGRADE IN PLACE: one-line installs default to the Desktop, so an
# existing install elsewhere (e.g. Documents) used to create a SECOND
# copy and leave the Run/autostart entry pointing at the old, unpatched
# exe. When -Destination was not supplied, reuse the registered HookIP
# exe's folder. Explicit -Destination always wins.
if (-not $PSBoundParameters.ContainsKey("Destination")) {
    try {
        $runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
        $runCmd = (Get-ItemProperty -Path $runKey -Name "HookIP" -ErrorAction SilentlyContinue).HookIP
        if ($runCmd -match 'HookIP\.exe') {
            $candidate = $runCmd.Trim().Trim('"')
            if (Test-Path -LiteralPath $candidate) {
                $Destination = Split-Path -Parent $candidate
            }
        }
    } catch { }
}
# NO third-party mirrors: the exe, the checksum and the installer itself
# must all come from GitHub only - a mirror serving a swapped exe would
# defeat the SHA-256 fail-closed design the app enforces on itself.
# EMPTY DESKTOP: on a redirected or locked-down profile
# [Environment]::GetFolderPath('Desktop') returns '' and the Join-Path
# below threw before the download even started. Fall back to a
# per-user programs folder, which always exists for the account.
# This MUST run before $dest is built from $Destination.
if (-not $Destination) {
    $Destination = Join-Path $env:LOCALAPPDATA 'Programs'
    $Destination = Join-Path $Destination 'HookIP'
    Write-Host "! Desktop folder not available - installing to $Destination" -ForegroundColor Yellow
}
$dest = Join-Path $Destination "HookIP.exe"
# NEVER download straight over the installed exe: the old script wrote the
# download to $dest BEFORE validating it, so a truncated download, an HTML
# captive-portal page or a checksum mismatch DELETED the user's working
# install (and a failed download left nothing behind). Everything is
# downloaded to $dest.new, verified there, and only then swapped in.
$tmp = "$dest.new"
Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
if (-not (Test-Path $Destination)) {
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
}

# PREFLIGHT: can the target even be replaced? A RUNNING exe (or one an
# antivirus scan has open) cannot be overwritten, and the old code only
# found out after a full download - the 'install did not work' report.
# Probe the FILE, not the process list: process names differ from file
# names, and a protected process hides its Path entirely.
if (Test-Path -LiteralPath $dest) {
    $locked = $false
    try {
        $probe = [IO.File]::Open($dest, [IO.FileMode]::Open,
                  [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        $probe.Close()
    } catch { $locked = $true }
    if ($locked) {
        throw ("HookIP.exe in $Destination cannot be replaced - it is
 running (or another program holds it open).
 Right-click HookIP's tray icon and choose Exit, then run the installer
 again. (Your settings and exclusions are kept.)")
    }
}

Write-Host "HookIP Installing HookIP -> $dest" -ForegroundColor Cyan

# downloads from GitHub only (github.com asset CDN); integrity is
# enforced by the SHA-256 check below
function Get-Asset($url, $out, $minBytes = 1KB) {
    # minBytes must fit the asset: the .sha256 file is ~100 BYTES - the
    # old fixed 1 KB gate deleted a perfectly valid checksum file and
    # silently downgraded verification
    foreach ($u in @($url)) {
        try {
            Invoke-WebRequest -Uri $u -OutFile $out -UseBasicParsing -UserAgent $UA
            if ((Get-Item $out -ErrorAction SilentlyContinue).Length -ge $minBytes) { return $true }
        } catch { }
    }
    return $false
}

# 1) gh CLI (works even while the repo is private)
$done = $false
$why = ""
if (Get-Command gh -ErrorAction SilentlyContinue) {
    try {
        gh release download -R $repo -p "HookIP.exe" -O $tmp --clobber 2>$null
        if ((Test-Path $tmp) -and ((Get-Item $tmp).Length -gt 1MB)) { $done = $true }
    } catch { }
}
# 2) plain GitHub API (for public repos)
$asset = $null
if (-not $done) {
    try {
        $release = Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest" -UserAgent $UA
        $asset = $release.assets | Where-Object name -eq "HookIP.exe"
        if (-not $asset) { throw "HookIP.exe asset not found in latest release." }
        if (Get-Asset $asset.browser_download_url $tmp) { $done = $true }
    } catch {
        $why = $_.Exception.Message
    }
    # 3) redirect form - for users where the API is blocked but
    #    github.com still answers
    if (-not $done -and $asset) {
        if (Get-Asset $asset.browser_download_url $tmp) { $done = $true }
    }
    if (-not $done) {
        try {
            $r = Invoke-WebRequest -Uri "https://github.com/$repo/releases/latest/download/HookIP.exe" `
                 -OutFile $tmp -UseBasicParsing -UserAgent $UA -PassThru
            if ((Test-Path $tmp) -and ((Get-Item $tmp).Length -gt 1MB)) { $done = $true }
        } catch {
            $why = $_.Exception.Message
        }
    }
}
if (-not $done) {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    if ($why -match 'being used by another process|in use') {
        $why = "HookIP.exe is already running from this folder - stop it (right-click its tray icon > Exit) and run the installer again."
    }
    throw @"

Download failed. ($why)
Tried: GitHub CLI, GitHub API and the release-redirect URL.
Fix either way:
  * check your internet / proxy (some networks block github.com), or
  * log in the GitHub CLI once:  gh auth login
    (then this installer uses your login automatically), or
  * download HookIP.exe manually from the Releases page.
"@
}

# A truncated download or an HTML/login page can exceed 1 MB and was
# previously installed unverified when the checksum asset was missing.
# Require a real Windows PE image (MZ header) first.
try {
    $fs = [IO.File]::OpenRead($tmp)
    $sig = New-Object byte[] 2
    $n = $fs.Read($sig, 0, 2)
    $fs.Close()
    if ($n -ne 2 -or $sig[0] -ne 0x4D -or $sig[1] -ne 0x5A) {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        throw "Downloaded HookIP.exe is not a Windows executable (missing MZ header)."
    }
} catch {
    if ($_.Exception.Message -like "*not a Windows executable*") { throw }
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    throw "Downloaded HookIP.exe could not be validated as a Windows executable."
}

# 4) verify SHA-256 checksum published alongside the exe (supply-chain
#    safety). Sources: the GitHub .sha256 asset, the release-redirect form
#    of that asset, then the sha256 printed in the release notes. No
#    third-party source is ever trusted. FAIL CLOSED: without a published
#    digest the download is refused (the old script installed it anyway
#    with a yellow "no checksum" warning).
$hashFile = Join-Path $env:TEMP "HookIP.exe.sha256.$PID"
Remove-Item -LiteralPath $hashFile -Force -ErrorAction SilentlyContinue
$expected = $null
try {
    if (Get-Command gh -ErrorAction SilentlyContinue) {
        gh release download -R $repo -p "HookIP.exe.sha256" -O $hashFile --clobber 2>$null
    }
} catch { }
try {
    if (-not (Test-Path $hashFile)) {
        try {
            $chk = Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest" -UserAgent $UA
            $chkAsset = $chk.assets | Where-Object name -eq "HookIP.exe.sha256"
            if ($chkAsset) {
                if (Get-Asset $chkAsset.browser_download_url $hashFile 16) { } else { Remove-Item $hashFile -ErrorAction SilentlyContinue }
            }
        } catch { }
    }
    if (-not (Test-Path $hashFile)) {
        # redirect form of the checksum asset: works where the API is blocked
        try {
            if (Get-Asset "https://github.com/$repo/releases/latest/download/HookIP.exe.sha256" $hashFile 16) { } else { Remove-Item $hashFile -ErrorAction SilentlyContinue }
        } catch { }
    }
    if (-not (Test-Path $hashFile)) {
        # release notes carry the sha256 too (immune to asset-CDN blocks).
        # EVERY 64-hex token is a candidate, not just the first: release
        # notes also carry unrelated digests (a changelog line, an older
        # build), and taking $Matches[0] compared the exe against the
        # WRONG hash, deleted it and printed "SHA-256 MISMATCH" - the
        # "install fails on some machines" report.
        try {
            $body = (Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest" -UserAgent $UA).body
            $hashes = [regex]::Matches($body, '\b([0-9a-fA-F]{64})\b')
            if ($hashes.Count -gt 0) {
                $expected = ($hashes | ForEach-Object { $_.Groups[1].Value.ToLower() } | Select-Object -Unique)
            }
        } catch { }
    }
    if (-not $expected -and (Test-Path $hashFile)) {
        $expected = (Get-Content $hashFile -TotalCount 1).Split(" ")[0].Trim().ToLower()
    }
} catch { }
Remove-Item -LiteralPath $hashFile -Force -ErrorAction SilentlyContinue
if (-not $expected) {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    throw "No SHA-256 checksum could be obtained for this release - the download was refused and nothing was changed. Check your internet/proxy and run the installer again, or download HookIP.exe from the Releases page."
}
$actual = (Get-FileHash $tmp -Algorithm SHA256).Hash.ToLower()
# $expected is a LIST when it came from the release notes: the exe has
# to match ONE of them, not the first one on the page.
if ($actual -notin @($expected)) {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    throw "SHA-256 MISMATCH for HookIP.exe! Download deleted; the existing install was left untouched. ($actual not in $($expected -join ', '))"
}
Write-Host "OK SHA-256 verified ($actual)" -ForegroundColor Green

# 5) swap the verified download into place; the old exe is restored if
#    the swap fails (never leave the user with no HookIP.exe)
$old = "$dest.old"
Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
$movedOld = $false
try {
    if (Test-Path -LiteralPath $dest) {
        Move-Item -LiteralPath $dest -Destination $old -Force
        $movedOld = $true
    }
    Move-Item -LiteralPath $tmp -Destination $dest -Force
} catch {
    if ($movedOld -and -not (Test-Path -LiteralPath $dest) -and (Test-Path -LiteralPath $old)) {
        try { Move-Item -LiteralPath $old -Destination $dest -Force } catch { }
    }
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    throw "Could not replace HookIP.exe in $Destination - close any running copy and run the installer again. ($($_.Exception.Message))"
}
Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue

Unblock-File $dest -ErrorAction SilentlyContinue
# Flush the Windows icon cache. The exe always carries its own blue
# icon, but Explorer caches file icons BY PATH: anyone who first
# installed v1.0.x (which shipped a wrong icon) keeps seeing that stale
# icon on the updated exe until the cache is flushed. SHCNE_ASSOCCHANGED
# makes Explorer drop every cached icon and re-extract - no reboot,
# no explorer restart needed; ie4uinit is belt-and-braces for Win10+.
try {
    Add-Type -Namespace Win32 -Name ShellNotify -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("shell32.dll")]
public static extern void SHChangeNotify(int wEventId, int uFlags, IntPtr dwItem1, IntPtr dwItem2);
'@
    [Win32.ShellNotify]::SHChangeNotify(0x08000000, 0, [IntPtr]::Zero, [IntPtr]::Zero)
} catch { }
foreach ($flag in @("-show", "-ClearIconCache")) {
    Start-Process ie4uinit.exe -ArgumentList $flag -WindowStyle Hidden -ErrorAction SilentlyContinue
}

Write-Host "OK HookIP installed ($([math]::Round((Get-Item $dest).Length / 1MB, 1)) MB)" -ForegroundColor Green
Write-Host "  Double-click it and press Start." -ForegroundColor Gray

if (-not $NoLaunch) { Start-Process $dest > $null }
# restore the caller's session setting (irm | iex shares it)
if ($null -ne $__prevEAP) { $ErrorActionPreference = $__prevEAP }
