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
set EXE_NAME=HookIP_%ARCH%
set ICON=assets\hookip.ico
set ARCH=x64
if /i "%PROCESSOR_ARCHITECTURE%"=="ARM64" set ARCH=ARM64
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
python -m PyInstaller --onefile --windowed %CLEAN% --noconfirm ^
  --name "%EXE_NAME%" ^
  --icon %ICON% ^
  --version-file "%VER_FILE%" ^
  --collect-submodules hookip ^
  --add-data "%ICON%;assets" ^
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
