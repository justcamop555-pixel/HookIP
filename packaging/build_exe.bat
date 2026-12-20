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
rem PyInstaller present? (skipped in fast mode — pip check costs seconds
rem and fast exists for the developer loop)
if not defined FAST (
  python -c "import PyInstaller" 2>nul || python -m pip install pyinstaller
)

rem ---- native C++ helper (x64 release) --------------------------------
rem The Python app keeps a pure-Python parser fallback, but the published
rem x64 exe ships HookIPNative.dll and uses it by default.
rem build_native.bat is INCREMENTAL: an up-to-date DLL costs ~0 s, so a
rem code-only rebuild no longer pays ~10 s of MSVC for nothing. A build
rem failure leaves NO DLL behind (the script deletes stale output first),
rem so the exe can never silently bundle a previous binary.
set NATIVE_DATA=
if /i "%ARCH%"=="x64" (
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
    echo NOTE: dumpbin unavailable - export names not verified in the build.
  ) else if errorlevel 1 exit /b 5
)
if not defined NATIVE_DATA (
  echo NOTE: no native helper built for %ARCH%; using the Python parser.
)

rem A RUNNING exe cannot be overwritten (PermissionError at the very end
rem of a 2-minute build — the classic wasted cycle). taskkill directly:
rem it exits 0 when something was killed and non-zero when no process by
rem that name exists — no tasklist|find pipeline (GNU find from Git Bash
rem shadows Windows find.exe depending on PATH and breaks the check).
taskkill /F /IM "%EXE_NAME%.exe" >nul 2>&1
rem THE PUBLISHED-NAME COPY counts too: dist\HookIP.exe is the same binary,
rem and the build ends by overwriting it with the fresh one. Only the -x64
rem name was killed, so a running dist\HookIP.exe held THAT file and
rem PyInstaller retried the append ("PermissionError, attempt #1 / 20") -
rem measured on two consecutive builds in this workspace. Both names are
rem stopped here; nothing is uploaded and nothing is published.
taskkill /F /IM "HookIP.exe" >nul 2>&1
if not errorlevel 1 timeout /t 1 /nobreak >nul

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

rem ---- version resource (generated from the LIVE __version__) -----------
set VER_FILE=%TEMP%\hookip_version_%EXE_NAME%.txt
python packaging\gen_version_info.py --exe-name "%EXE_NAME%.exe" --out "%VER_FILE%"
if errorlevel 1 (
  echo FAILED: version resource generation failed — see gen_version_info.py
  exit /b 1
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
python -m PyInstaller --onefile --windowed %CLEAN% --noconfirm ^
  --name "%EXE_NAME%" ^
  --icon %ICON% ^
  --version-file "%VER_FILE%" ^
  %EXCLUDES% ^
  --collect-submodules hookip ^
  --add-data "%ICON%;assets" ^
  %NATIVE_DATA% ^
  --add-data "assets\hookip.ico;assets" ^
  --add-data "assets\hookip_test.ico;assets" ^
  --add-data "assets\hookip_32.png;assets" ^
  --add-data "assets\hookip_test_32.png;assets" ^
  --add-data "assets\certs;certs" ^
  --add-data "docs\FAQ.txt;." ^
  run_hookip.py
if errorlevel 1 (
  echo.
  echo FAILED: PyInstaller exited with an error - no exe was updated.
  if exist "dist\%EXE_NAME%.exe.prev" (
    move /y "dist\%EXE_NAME%.exe.prev" "dist\%EXE_NAME%.exe" >nul 2>&1
    echo Restored the previous dist\%EXE_NAME%.exe.
  )
  exit /b 1
)
if not exist "dist\%EXE_NAME%.exe" (
  echo.
  echo FAILED: dist\%EXE_NAME%.exe was not produced.
  if exist "dist\%EXE_NAME%.exe.prev" (
    move /y "dist\%EXE_NAME%.exe.prev" "dist\%EXE_NAME%.exe" >nul 2>&1
    echo Restored the previous dist\%EXE_NAME%.exe.
  )
  exit /b 1
)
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
for /f "skip=1 tokens=* delims=" %%h in ('certutil -hashfile "dist\%EXE_NAME%.exe" SHA256') do if not defined EXE_SHA set "EXE_SHA=%%h"
rem ---- the .sha256 files are WRITTEN HERE, from the bytes just built ------
rem They used to be refreshed by hand, and that silently went wrong: a
rem build where PyInstaller retried the append ("PermissionError, attempt
rem #1 / 20") produced a fresh exe while the checked-in .sha256 still held
rem the PREVIOUS build's hash - so every user verifying the download was
rem told a correct file was corrupt. The hash below is computed from the
rem finished artifact, and the published-name copy gets the SAME bytes and
rem the SAME hash, so the two can never disagree.
rem   test variant: the -Test exe is never uploaded, so no hash file for it
if "%VARIANT%"=="published" if defined EXE_SHA (
  copy /y "dist\%EXE_NAME%.exe" "dist\HookIP.exe" >nul
  > "dist\%EXE_NAME%.exe.sha256" echo %EXE_SHA%
  > "dist\HookIP.exe.sha256" echo %EXE_SHA%
  echo Hash files: dist\%EXE_NAME%.exe.sha256 + dist\HookIP.exe.sha256
)
set "NATIVE_STATE=python-only"
if defined NATIVE_DATA set "NATIVE_STATE=HookIPNative.dll bundled"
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
where dumpbin >nul 2>&1
if errorlevel 1 exit /b 2
set "MISSING="
rem EVERY SYMBOL hookip/native.py MAPS, not a sample of six. The list used
rem to stop at selftest, so a DLL that lost hookip_plan_strategy - the ONE
rem planner the connection path uses for the 'smart' and 'random'
rem strategies - still shipped, and every connection quietly planned in
rem Python instead of the native helper. It now covers the FULL 24-symbol
rem map (it used to list 11 of 24, so the spark/layout/tier/shade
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
            hookip_spark_peak hookip_layout_cols) do (
  dumpbin /nologo /exports "%~1" 2>nul | findstr /r /c:" %%e$" >nul 2>&1
  if errorlevel 1 set "MISSING=!MISSING! %%e"
)
if defined MISSING (
  echo FAILED: HookIPNative.dll is missing exports:!MISSING!
  exit /b 1
)
echo Native exports verified: all 24 hookip_* symbols from native._API_MAP
exit /b 0
