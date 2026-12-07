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
set NATIVE_DATA=
if /i "%ARCH%"=="x64" (
  call packaging\build_native.bat
  if errorlevel 1 exit /b 4
  if exist "native\build\HookIPNative.dll" (
    set NATIVE_DATA=--add-binary "native\build\HookIPNative.dll;assets"
  )
) else (
  echo NOTE: no native helper built for %ARCH%; using the Python parser.
)

rem A RUNNING exe cannot be overwritten (PermissionError at the very end
rem of a 2-minute build — the classic wasted cycle). taskkill directly:
rem it exits 0 when something was killed and non-zero when no process by
rem that name exists — no tasklist|find pipeline (GNU find from Git Bash
rem shadows Windows find.exe depending on PATH and breaks the check).
taskkill /F /IM "%EXE_NAME%.exe" >nul 2>&1
if not errorlevel 1 (
  echo Killed the running %EXE_NAME%.exe so the build can overwrite it...
  timeout /t 1 /nobreak >nul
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
  run_hookip.py
if errorlevel 1 (
  echo.
  echo FAILED: PyInstaller exited with an error — no exe was updated.
  exit /b 1
)
if not exist "dist\%EXE_NAME%.exe" (
  echo.
  echo FAILED: dist\%EXE_NAME%.exe was not produced.
  exit /b 1
)
echo.
echo Done: dist\%EXE_NAME%.exe
endlocal
exit /b 0
