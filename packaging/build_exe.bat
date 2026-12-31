@echo off
rem Builds the portable HookIP_<arch>.exe with PyInstaller.
rem
rem   build_exe.bat              = the PUBLISHED build: blue icon, HookIP_<arch>.exe
rem   build_exe.bat test         = the LOCAL TEST build: orange icon,
rem                                HookIP-Test_<arch>.exe — visually distinct
rem                                so it can never be mistaken for (or uploaded
rem                                over) the published GitHub version.
rem   build_exe.bat fast         = skip --clean (incremental analysis, much
rem                                faster) and the pip check — for the
rem                                developer loop after code-only changes.
rem   build_exe.bat test fast    = the fast test build (args in any order).
rem
rem The version resource is GENERATED from hookip/__init__.py __version__
rem every build (packaging\gen_version_info.py) — the checked-in
rem version_info.txt is only a template and can never go stale again.
rem
rem Exits 0 only when the exe was actually produced; a PyInstaller failure
rem prints FAILED and exits 1 (the old script printed "Done" regardless).
setlocal enabledelayedexpansion
cd /d "%~dp0.."

rem ---- argument parsing -------------------------------------------------
rem Variant: default = published (blue icon); "test" = the orange test
rem icon under a -Test exe name (the app detects the -Test name at runtime
rem and uses the orange icon + TEST title marker itself)
rem ---- 64-bit build gate -------------------------------------------------
rem The published name MUST describe the binary PyInstaller actually
rem produces. PROCESSOR_ARCHITECTURE describes the shell, not the Python
rem interpreter: 32-bit Python on x64 would still be labelled x64. Ask the
rem interpreter itself and refuse a 32-bit build outright.
where python >nul 2>&1
if errorlevel 1 (
  echo ERROR: python was not found on PATH - HookIP needs 64-bit Python.
  exit /b 3
)
python -c "import struct,sys; sys.exit(0 if struct.calcsize('P') == 8 else 1)" >nul 2>&1
if errorlevel 1 (
  echo ERROR: HookIP must be built with 64-bit Python. Install Python x64
  echo        and make sure "python" resolves to it, then rebuild.
  exit /b 3
)
set ARCH=
set PYARCH=
for /f "delims=" %%m in ('python -c "import platform;print(platform.machine())"') do set PYARCH=%%m
if /i "%PYARCH%"=="AMD64" set ARCH=x64
if /i "%PYARCH%"=="X86_64" set ARCH=x64
if /i "%PYARCH%"=="ARM64" set ARCH=ARM64
if /i "%PYARCH%"=="AARCH64" set ARCH=ARM64
if not defined ARCH (
  echo ERROR: unsupported Python machine "%PYARCH%" - HookIP publishes
  echo        x64 and ARM64 builds only.
  exit /b 3
)
set EXE_NAME=HookIP_%ARCH%
set ICON=assets\hookip.ico
set FAST=
set VARIANT=published
for %%a in (%*) do (
  if /i "%%a"=="test" (
    set EXE_NAME=HookIP-Test_%ARCH%
    set ICON=assets\hookip_test.ico
    set VARIANT=test
  ) else if /i "%%a"=="fast" (
    set FAST=1
  ) else (
    echo ERROR: unknown argument "%%a" — valid: test, fast
    echo   build_exe.bat [test] [fast]
    exit /b 2
  )
)

rem ---- preflight --------------------------------------------------------
rem PyInstaller present? (skipped in fast mode — the import check costs
rem seconds and fast exists for the developer loop). The build never runs
rem pip / reaches the network by itself: HookIP has NO pip dependencies,
rem and PyInstaller is an optional build-time tool. If it is missing, say
rem so with the exact command and stop.
if not defined FAST (
  python -c "import PyInstaller" >nul 2>&1
  if errorlevel 1 (
    echo PyInstaller is not installed. It is only a BUILD tool - HookIP has
    echo no runtime pip dependencies. Install it yourself with:
    echo   python -m pip install pyinstaller
    echo then run this script again.
    exit /b 1
  )
)

rem ---- native helpers (x64 release) ------------------------------------
rem The Python app keeps pure-Python fallbacks, but the published x64 exe
rem ships HookIPNative.dll (TLS parser/planner) and HookIPCore.dll (the
rem Rust core: directlist, asciiart, hotpath, netif, dnsmsg, faq, tzinfo,
rem netblock, uwp, update/reach/notify/perf and the stage-3 proxy,
rem firewall and diagnostic policy helpers) and uses them by default. Both
rem build scripts are
rem INCREMENTAL, and a build failure
rem leaves NO DLL behind so the exe can never silently bundle a stale one.
set NATIVE_DATA=
set CORE_DATA=
if /i "%ARCH%"=="x64" (
  call packaging\build_core.bat
  if errorlevel 1 (
    echo FAILED: the Rust core helper did not build. The exe is NOT built.
    exit /b 4
  )
  if not exist "native\build\HookIPCore.dll" (
    echo FAILED: native\build\HookIPCore.dll is missing after the build.
    exit /b 4
  )
  set CORE_DATA=--add-binary "native\build\HookIPCore.dll;assets"
  call packaging\build_native.bat
  if errorlevel 1 (
    echo FAILED: the native helper did not build. The exe is NOT built,
    echo        because shipping it without HookIPNative.dll would fall
    echo        back to the slow Python parser on every connection.
    exit /b 4
  )
  if not exist "native\build\HookIPNative.dll" (
    echo FAILED: native\build\HookIPNative.dll is missing after the build.
    exit /b 4
  )
  set NATIVE_DATA=--add-binary "native\build\HookIPNative.dll;assets"
  rem dumpbin lives with cl.exe. build_native.bat exports the tool DIRECTORY
  rem (PATH changes never reach the parent shell); put it on THIS PATH for
  rem the export-manifest check.
)
rem EXPORT MANIFEST CHECK - OUTSIDE the if-block on purpose: %-expanded
rem variables inside a ( ) block are expanded when the WHOLE block is parsed,
rem so %VC_BIN_DIR% (set by build_native.bat DURING the block) would still
rem read empty there and the check silently degraded to "dumpbin
rem unavailable". It runs here, where delayed expansion is not needed.
if defined NATIVE_DATA (
  if defined VC_BIN_DIR if exist "%VC_BIN_DIR%dumpbin.exe" set "PATH=%VC_BIN_DIR%;%PATH%"
  call :manifest_check "native\build\HookIPNative.dll"
  if errorlevel 2 (
    echo FAILED: dumpbin is unavailable - the Rust DLL exports cannot be verified.
    echo        The exe is NOT built. Install the Visual Studio C++ tools.
    exit /b 5
  )
  if errorlevel 1 exit /b 5
  rem THE C++ REFERENCE IS HELD TO THE SAME CONTRACT: build_native.bat compiles
  rem it from the same .def list, so a drift there is a build failure too.
  call :manifest_check "native\build\HookIPNativeCpp.dll"
  if errorlevel 2 (
    echo FAILED: dumpbin is unavailable - the C++ reference exports cannot be verified.
    echo        The exe is NOT built. Install the Visual Studio C++ tools.
    exit /b 5
  )
  if errorlevel 1 exit /b 5
)
if defined CORE_DATA (
  if defined VC_BIN_DIR if exist "%VC_BIN_DIR%dumpbin.exe" set "PATH=%VC_BIN_DIR%;%PATH%"
  call :core_manifest_check "native\build\HookIPCore.dll"
  if errorlevel 2 (
    echo FAILED: dumpbin is unavailable - the Rust core DLL exports cannot be verified.
    echo        The exe is NOT built. Install the Visual Studio C++ tools.
    exit /b 5
  )
  if errorlevel 1 exit /b 5
)
if not defined NATIVE_DATA (
  echo NOTE: no native helper built for %ARCH%; using the Python parser.
)

rem A RUNNING exe cannot be overwritten (PermissionError at the very end
rem of a 2-minute build — the classic wasted cycle). taskkill directly:
rem it exits 0 when something was killed and non-zero when no process by
rem that name exists — no tasklist|find pipeline (GNU find from Git Bash
rem shadows Windows find.exe depending on PATH and breaks the check).
rem WAIT WHEN EITHER KILL SUCCEEDED: the old form waited only when the
rem SECOND taskkill returned 0, so a build that killed HookIP_x64.exe while
rem no dist\HookIP.exe was running skipped the wait entirely. Use ping:
rem the timeout command aborts under redirected stdin ("Input redirection
rem is not supported"), ping works in every console/redirect context.
set "KILLED="
taskkill /F /IM "%EXE_NAME%.exe" >nul 2>&1 && set "KILLED=1"
rem THE PUBLISHED-NAME COPY counts too: dist\HookIP.exe is the same binary,
rem and the build ends by overwriting it with the fresh one. Only the -x64
rem name was killed, so a running dist\HookIP.exe held THAT file and
rem PyInstaller retried the append ("PermissionError, attempt #1 / 20") -
rem measured on two consecutive builds in this workspace. Both names are
rem stopped here; nothing is uploaded and nothing is published.
taskkill /F /IM "HookIP.exe" >nul 2>&1 && set "KILLED=1"
if defined KILLED ping -n 2 127.0.0.1 >nul

rem ---- version resource (generated from the LIVE __version__) -----------
rem GENERATE THIS BEFORE MOVING THE OLD EXE ASIDE: the stale-artifact guard
rem below moves dist\%EXE_NAME%.exe to .prev, and a failure here used to
rem exit WITHOUT restoring it - leaving dist\ with no exe and a stray .prev
rem file. Version generation touches no dist file, so doing it first keeps
rem the previous build in place on failure.
rem unique temp name (a fixed one can collide with a concurrent build) and
rem it is deleted again below - no hookip_version_*.txt left in %TEMP%.
set "VER_FILE=%TEMP%\hookip_version_%EXE_NAME%_%RANDOM%.txt"
python packaging\gen_version_info.py --exe-name "%EXE_NAME%.exe" --out "%VER_FILE%"
if errorlevel 1 (
  del /q "%VER_FILE%" >nul 2>&1
  echo FAILED: version resource generation failed — see gen_version_info.py
  exit /b 1
)

rem STALE-ARTIFACT GUARD: a failed PyInstaller can leave the PREVIOUS exe
rem in dist\, and every later "it did not change" report traces back to
rem exactly that. The PREVIOUS artifact is moved aside and restored on any
rem failure, so dist\ always holds the LAST GOOD build instead of a
rem half-written file.
rem (The "PermissionError ... _append_data_to_exe, attempt #1 / 20"
rem warnings below are harmless: PyInstaller appends the PKG to a fresh
rem exe while AV/indexing still has the previous file open, and it retries
rem by design. The build still exits 0 and the exe is verified below.)
if exist "dist\%EXE_NAME%.exe" (
  move /y "dist\%EXE_NAME%.exe" "dist\%EXE_NAME%.exe.prev" >nul 2>&1
)

rem ---- build ------------------------------------------------------------
set CLEAN=--clean
if defined FAST set CLEAN=
echo Building %EXE_NAME%.exe %VARIANT% variant (icon: %ICON%) %CLEAN%...
rem EXCLUDES (exe load speed — every excluded module is ~0.1-0.8 MB the
rem bootloader does NOT extract and the AV does NOT scan on launch; all
rem verified unused by hookip at runtime — see the launch-speed round):
rem   pyexpat (xml parser), _zstd/_bz2/_lzma (compression formats zipfile never
rem   touches at runtime), _decimal (json uses _json), unittest/pydoc/
rem   doctest/argparse (dev tooling), asyncio/multiprocessing/concurrent
rem   (never used), xml/email/http.server (never used).
rem   sqlite3 (no database), lib2to3/idlelib/tkinter.test (dev tooling),
rem   PIL/numpy (never imported), setuptools/pip/pkg_resources/venv/
rem   ensurepip/distutils (install-time only), zoneinfo (time.strftime),
rem   xmlrpc/wsgiref/ftplib/netrc/nntplib/imaplib/poplib/smtplib/telnetlib
rem   (unused stdlib clients). Each exclusion is a real size saving;
rem   anything a module ACTUALLY imports stays by definition.
set EXCLUDES=--exclude-module pyexpat --exclude-module _zstd --exclude-module _bz2 --exclude-module _lzma --exclude-module _decimal --exclude-module unittest --exclude-module pydoc --exclude-module doctest --exclude-module argparse --exclude-module asyncio --exclude-module multiprocessing --exclude-module concurrent --exclude-module xml --exclude-module curses 
set EXCLUDES=%EXCLUDES% --exclude-module sqlite3 --exclude-module lib2to3 --exclude-module idlelib --exclude-module tkinter.test --exclude-module PIL --exclude-module numpy --exclude-module setuptools --exclude-module pip --exclude-module pkg_resources --exclude-module zoneinfo --exclude-module xmlrpc --exclude-module wsgiref --exclude-module ftplib --exclude-module netrc --exclude-module nntplib --exclude-module imaplib --exclude-module poplib --exclude-module smtplib --exclude-module telnetlib --exclude-module distutils --exclude-module venv --exclude-module ensurepip
rem EXTRACTION LOCATION (the "Failed to load Python DLL ... python315.dll"
rem reports): onefile extracts ~50 MB to a fresh _MEI* directory on every
rem launch. %TEMP% is the default, but it is the first place storage
rem cleaners wipe, AppLocker/AV policies block executable loading from, and
rem an antivirus scans the 50 MB extraction every time. A per-user folder
rem under %LOCALAPPDATA% is always writable without admin and is not the
rem temp directory. %% escapes the percent sign for cmd so the LITERAL
rem %LOCALAPPDATA% is stored in the bootloader and expanded on the user's
rem machine at RUNTIME (expanding it here would bake the builder's path).
rem --noupx is explicit: UPX-packed onefile binaries are a top antivirus
rem false-positive trigger and this build must never be compressed even
rem if a build machine happens to have upx.exe on PATH.
python -m PyInstaller --onefile --windowed --noupx %CLEAN% --noconfirm ^
  --runtime-tmpdir "%%LOCALAPPDATA%%\HookIP\rt" ^
  --name "%EXE_NAME%" ^
  --icon "%ICON%" ^
  --version-file "%VER_FILE%" ^
  %EXCLUDES% ^
  --collect-submodules hookip ^
  --add-data "%ICON%;assets" ^
  %NATIVE_DATA% ^
  %CORE_DATA% ^
  --add-data "assets\hookip.ico;assets" ^
  --add-data "assets\hookip_test.ico;assets" ^
  --add-data "assets\hookip_32.png;assets" ^
  --add-data "assets\hookip_test_32.png;assets" ^
  --add-data "assets\certs;certs" ^
  --add-data "docs\FAQ.txt;." ^
  run_hookip.py
if errorlevel 1 (
  del /q "%VER_FILE%" >nul 2>&1
  echo.
  echo FAILED: PyInstaller exited with an error - no exe was updated.
  if exist "dist\%EXE_NAME%.exe.prev" (
    move /y "dist\%EXE_NAME%.exe.prev" "dist\%EXE_NAME%.exe" >nul 2>&1
    echo Restored the previous dist\%EXE_NAME%.exe.
  )
  exit /b 1
)
if not exist "dist\%EXE_NAME%.exe" (
  del /q "%VER_FILE%" >nul 2>&1
  echo.
  echo FAILED: dist\%EXE_NAME%.exe was not produced.
  if exist "dist\%EXE_NAME%.exe.prev" (
    move /y "dist\%EXE_NAME%.exe.prev" "dist\%EXE_NAME%.exe" >nul 2>&1
    echo Restored the previous dist\%EXE_NAME%.exe.
  )
  exit /b 1
)
del /q "%VER_FILE%" >nul 2>&1
if exist "dist\%EXE_NAME%.exe.prev" del /q "dist\%EXE_NAME%.exe.prev" >nul 2>&1
rem ---- FAQ.txt beside the exe (the FAQ tab reads it at RUN time) --------
rem It is bundled too (--add-data above) so the tab works from a bare exe,
rem but a visible copy is what the user can read, correct and replace
rem without a rebuild - and it keeps the FAQ tab and the GitHub copy one
rem file. A missing copy is copied here; an EXISTING one is never
rem overwritten unless it is an exact copy of the shipped one.
if exist "docs\FAQ.txt" (
  if exist "dist\FAQ.txt" (
    fc /b "docs\FAQ.txt" "dist\FAQ.txt" >nul 2>&1
    if errorlevel 1 (
      echo Note: dist\FAQ.txt is your local copy - left untouched.
    ) else (
      copy /y "docs\FAQ.txt" "dist\FAQ.txt" >nul
    )
  ) else (
    copy /y "docs\FAQ.txt" "dist\FAQ.txt" >nul
  )
)
if exist "dist\FAQ.txt" (
  for %%f in ("dist\FAQ.txt") do set "FAQ_BYTES=%%~zf"
  echo FAQ: dist\FAQ.txt  !FAQ_BYTES! bytes
) else (
  echo WARNING: FAQ.txt was not placed beside the exe - the FAQ tab will
  echo          fall back to the copy inside the exe.
)
echo.
echo Done: dist\%EXE_NAME%.exe
rem ---- one-line build summary (size, hash, native status) --------------
rem Saves the manual follow-up ("how big is it? which hash? is the DLL
rem inside?") on every publish and every smoke test.
for %%f in ("dist\%EXE_NAME%.exe") do set "EXE_BYTES=%%~zf"
if exist "dist\FAQ.txt" for %%f in ("dist\FAQ.txt") do set "FAQ_BYTES=%%~zf"
rem HASH FROM THE FINISHED ARTIFACT. Python is already required for this
rem build and prints a bare lowercase hex digest; certutil is only the
rem fallback (its output is locale-wrapped on some systems). The answer is
rem validated (exactly 64 characters) before it can reach a .sha256 file -
rem an empty or truncated hash must never be written as if it were real.
set "EXE_SHA="
for /f "usebackq delims=" %%h in (`python -c "import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" "dist\%EXE_NAME%.exe" 2^>nul`) do set "EXE_SHA=%%h"
if not defined EXE_SHA (
  for /f "skip=1 tokens=* delims=" %%h in ('certutil -hashfile "dist\%EXE_NAME%.exe" SHA256') do if not defined EXE_SHA set "EXE_SHA=%%h"
)
if defined EXE_SHA set "EXE_SHA=%EXE_SHA: =%"
set "HASH_OK="
if not defined EXE_SHA goto :hash_checked
if "!EXE_SHA:~63,1!"=="" goto :hash_checked
if not "!EXE_SHA:~64,1!"=="" goto :hash_checked
set "HASH_OK=1"
:hash_checked
if defined HASH_OK goto :hash_valid
set "EXE_SHA="
:hash_valid
rem ---- the .sha256 files are WRITTEN HERE, from the bytes just built ------
rem They used to be refreshed by hand, and that silently went wrong: a
rem build where PyInstaller retried the append ("PermissionError, attempt
rem #1 / 20") produced a fresh exe while the checked-in .sha256 still held
rem the PREVIOUS build's hash - so every user verifying the download was
rem told a correct file was corrupt. The hash below is computed from the
rem finished artifact, and the published-name copy gets the SAME bytes and
rem the SAME hash, so the two can never disagree.
rem   test variant: the -Test exe is never uploaded, so no hash file for it
if not "%VARIANT%"=="published" goto :after_sha_files
if not defined EXE_SHA (
  echo FAILED: could not compute a valid SHA-256 for dist\%EXE_NAME%.exe
  exit /b 1
)
rem RETRY the published-name copy and PROVE it: the old line ignored the
rem copy result and still wrote matching .sha256 files, so a locked/AV-held
rem dist\HookIP.exe could stay STALE while its hash file claimed the new
rem build. fc /b confirms the bytes are identical before the hashes are
rem written.
set "PUBTRIES=0"
:copy_pub_retry
copy /y "dist\%EXE_NAME%.exe" "dist\HookIP.exe" >nul 2>&1
if not errorlevel 1 goto :copy_pub_ok
set /a PUBTRIES+=1
if !PUBTRIES! GEQ 10 (
  echo FAILED: could not refresh dist\HookIP.exe from dist\%EXE_NAME%.exe ^(locked^).
  exit /b 1
)
ping -n 2 127.0.0.1 >nul
goto :copy_pub_retry
:copy_pub_ok
fc /b "dist\HookIP.exe" "dist\%EXE_NAME%.exe" >nul 2>&1
if errorlevel 1 (
  echo FAILED: dist\HookIP.exe differs from dist\%EXE_NAME%.exe after copy.
  exit /b 1
)
> "dist\%EXE_NAME%.exe.sha256" echo !EXE_SHA!
> "dist\HookIP.exe.sha256" echo !EXE_SHA!
echo Hash files: dist\%EXE_NAME%.exe.sha256 + dist\HookIP.exe.sha256
:after_sha_files
set "NATIVE_STATE=python-only"
if defined NATIVE_DATA set "NATIVE_STATE=HookIPNative.dll bundled"
if defined CORE_DATA set "NATIVE_STATE=HookIPNative.dll + HookIPCore.dll bundled"
echo Summary: %EXE_NAME%.exe  %EXE_BYTES% bytes  %NATIVE_STATE%
if defined FAQ_BYTES echo FAQ beside it: dist\FAQ.txt  !FAQ_BYTES! bytes
if defined EXE_SHA echo SHA-256: !EXE_SHA!
endlocal
exit /b 0

rem ---- helper: does the DLL export what the Python bridge calls? --------
rem A renamed/mangled export used to surface only at RUNTIME (the app fell
rem back to the Python parser silently, and "the DLL is bundled" looked
rem true). dumpbin runs here, where a link problem belongs, and a missing
rem symbol fails the build before PyInstaller spends two minutes.
:manifest_check
set "DBIN="
for /f "delims=" %%d in ('where dumpbin 2^>nul') do if not defined DBIN set "DBIN=%%~dpd"
rem Second chance when build_native.bat was skipped as "up to date" in a
rem plain terminal (no vcvars): locate dumpbin the same way build_native
rem does - vswhere, then the usual Visual Studio directories.
if not defined DBIN call :find_dumpbin_dir_local
if not defined DBIN exit /b 2
set "PATH=%DBIN%;%PATH%"
rem ONE dumpbin run per DLL (the old loop ran dumpbin once per symbol - 33
rem process launches per DLL). It is checked for both the shipped Rust DLL
rem and the C++ reference DLL: both must export the full 39-symbol map.
set "EXP_TMP=%TEMP%\hookip_exports_%RANDOM%.txt"
dumpbin /nologo /exports "%~1" > "%EXP_TMP%" 2>nul
if errorlevel 1 (
  del /q "%EXP_TMP%" >nul 2>&1
  echo FAILED: dumpbin could not read the exports of %~nx1.
  exit /b 1
)
set "MISSING="
rem EVERY SYMBOL hookip/native.py MAPS, not a sample of six. The list used
rem to stop at selftest, so a DLL that lost hookip_plan_strategy - the ONE
rem planner the connection path uses for the 'smart' and 'random'
rem strategies - still shipped, and every connection quietly planned in
rem Python instead of the native helper. It now covers the FULL 39-symbol
rem map (it used to list 11 of 24, so the spark/layout/tier/shade/resize
rem exports could vanish from the DLL and the build still said "verified").
rem Keep this list in step with native._API_MAP and the exports of BOTH
rem implementations (Rust hookip_native/src/lib.rs, C++ hookip_native.cpp):
rem test_native_helpers.py::asserts they agree.
for %%e in (hookip_native_abi hookip_native_impl hookip_parse_client_hello ^
            hookip_fragment_chunk hookip_plan hookip_plan_strategy ^
            hookip_plan_load hookip_load_level hookip_set_load ^
            hookip_split_copy hookip_selftest hookip_spring01 ^
            hookip_tier hookip_set_tier hookip_shade_at hookip_shade_clear ^
            hookip_shade_lookup hookip_shade_warm hookip_shade_steps_tier ^
            hookip_shades_fill hookip_shades_pack hookip_spark_frame ^
            hookip_spark_peak hookip_spark_push hookip_spark_clear ^
            hookip_spark_ring_info hookip_spark_ring_peak ^
            hookip_spark_ring_sig hookip_spark_ring_frame ^
            hookip_layout_cols ^
            hookip_resize_arm hookip_resize_step hookip_resize_end ^
            hookip_resize_phase hookip_resize_available hookip_resize_warm ^
            hookip_resize_release hookip_resize_install hookip_resize_uninstall) do (
  findstr /r /c:" %%e$" "%EXP_TMP%" >nul 2>&1
  if errorlevel 1 set "MISSING=!MISSING! %%e"
)
del /q "%EXP_TMP%" >nul 2>&1
if defined MISSING (
  echo FAILED: %~nx1 is missing exports:!MISSING!
  exit /b 1
)
echo Native exports verified: %~nx1 - all 39 hookip_* symbols from native._API_MAP
exit /b 0

rem ---- helper: does the Rust core DLL export every core entry point? -----
:core_manifest_check
set "DBIN="
for /f "delims=" %%d in ('where dumpbin 2^>nul') do if not defined DBIN set "DBIN=%%~dpd"
if not defined DBIN call :find_dumpbin_dir_local
if not defined DBIN exit /b 2
set "PATH=%DBIN%;%PATH%"
set "EXP_TMP=%TEMP%\hookip_core_exports_%RANDOM%.txt"
dumpbin /nologo /exports "%~1" > "%EXP_TMP%" 2>nul
if errorlevel 1 (
  del /q "%EXP_TMP%" >nul 2>&1
  echo FAILED: dumpbin could not read the exports of %~nx1.
  exit /b 1
)
set "MISSING="
rem Keep this list in step with hookip/rustcore.py and the 62 C ABI
rem exports in native/hookip_core (checked by tests/test_rust_core.py).
for %%c in (hookip_core_abi hookip_core_direct_matches ^
            hookip_core_direct_host hookip_core_direct_pac_rules ^
            hookip_core_ascii_pieces hookip_core_ascii_caption ^
            hookip_core_ascii_detail hookip_core_ascii_render ^
            hookip_core_max_piece_hostname ^
            hookip_core_pieces_carry_hostname hookip_core_slices_check ^
            hookip_core_netif_kind hookip_core_dnsmsg_is_truncated ^
            hookip_core_dnsmsg_response_matches ^
            hookip_core_dnsmsg_parse_response ^
            hookip_core_faq_parse hookip_core_tzinfo_label ^
            hookip_core_tzinfo_fmt_offset ^
            hookip_core_netblock_parse_wlan ^
            hookip_core_uwp_parse_exemptions ^
            hookip_core_uwp_parse_packages ^
            hookip_core_uwp_is_os_package ^
            hookip_core_uwp_describe hookip_core_uwp_advice ^
            hookip_core_update_ver_tuple hookip_core_update_rule ^
            hookip_core_update_release hookip_core_update_check ^
            hookip_core_reach_classify hookip_core_reach_looks_html ^
            hookip_core_reach_to_self hookip_core_notify_esc ^
            hookip_core_notify_state_reason hookip_core_notify_script ^
            hookip_core_perf_plan ^
            hookip_core_proxy_norm_domain hookip_core_proxy_is_loopback ^
            hookip_core_proxy_catchall hookip_core_proxy_shexp_match ^
            hookip_core_proxy_upstream_target ^
            hookip_core_proxy_upstream_field_error ^
            hookip_core_proxy_masked_up hookip_core_proxy_host_header ^
            hookip_core_proxy_link_local hookip_core_proxy_ipv6_only ^
            hookip_core_proxy_parse_hostport ^
            hookip_core_proxy_split_abs_target ^
            hookip_core_proxy_valid_authority_host ^
            hookip_core_proxy_is_ip_literal hookip_core_proxy_host_flags ^
            hookip_core_fw_port_scope_has hookip_core_fw_rule_scope ^
            hookip_core_fw_allow_covers hookip_core_fw_rule_profile_hit ^
            hookip_core_fw_out_block_on_active hookip_core_fw_is_python_exe ^
            hookip_core_fw_ps_quote ^
            hookip_core_diag_is_self_report hookip_core_diag_is_blocking ^
            hookip_core_diag_clip_context hookip_core_diag_repeat_key ^
            hookip_core_diag_failure_text) do (
  findstr /r /c:" %%c$" "%EXP_TMP%" >nul 2>&1
  if errorlevel 1 set "MISSING=!MISSING! %%c"
)
del /q "%EXP_TMP%" >nul 2>&1
if defined MISSING (
  echo FAILED: %~nx1 is missing exports:!MISSING!
  exit /b 1
)
echo Core exports verified: %~nx1 - all 62 hookip_core_* symbols
exit /b 0

rem ---- helper: find the directory that holds dumpbin.exe (no vcvars) ------
:find_dumpbin_dir_local
set "DBIN="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
  for /f "usebackq delims=" %%i in (`"%VSWHERE%" -all -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2^>nul`) do (
    for /d %%v in ("%%i\VC\Tools\MSVC\*") do (
      if not defined DBIN if exist "%%v\bin\Hostx64\x64\dumpbin.exe" set "DBIN=%%v\bin\Hostx64\x64\"
    )
  )
)
if defined DBIN goto :eof
if exist "%VSWHERE%" (
  for /f "usebackq delims=" %%i in (`"%VSWHERE%" -all -products * -property installationPath 2^>nul`) do (
    for /d %%v in ("%%i\VC\Tools\MSVC\*") do (
      if not defined DBIN if exist "%%v\bin\Hostx64\x64\dumpbin.exe" set "DBIN=%%v\bin\Hostx64\x64\"
    )
  )
)
if defined DBIN goto :eof
for %%r in ("%ProgramFiles%\Microsoft Visual Studio" "%ProgramFiles(x86)%\Microsoft Visual Studio") do (
  for /d %%p in ("%%~r\*") do (
    for /d %%e in ("%%~p\*") do (
      for /d %%v in ("%%~e\VC\Tools\MSVC\*") do (
        if not defined DBIN if exist "%%v\bin\Hostx64\x64\dumpbin.exe" set "DBIN=%%v\bin\Hostx64\x64\"
      )
    )
  )
)
goto :eof
