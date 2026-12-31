@echo off
rem Build the pure-logic Rust core helper (x64) used by directlist, asciiart,
rem hotpath, netif, dnsmsg, faq, tzinfo, netblock, uwp, the update checker,
rem reach/notify/perf and the stage-3 proxy/firewall/diag-policy helpers.
rem Every caller keeps its complete Python fallback, so the app still works
rem if HookIPCore.dll is absent, old (missing optional export groups) or refused.
rem
rem   build_core.bat        = incremental: rebuilds only when a source is
rem                           newer than native\build\HookIPCore.dll
rem   build_core.bat force  = unconditional rebuild
rem
rem The crate is zero-dependency and built offline; cargo test runs before
rem the release DLL is copied so a failing Rust unit test fails the build.
setlocal EnableExtensions
set "ROOT=%~dp0.."
set "OUT=%ROOT%\native\build"
set "RUSTDIR=%ROOT%\native\hookip_core"
set "RUSTLIB=%RUSTDIR%\src\lib.rs"
set "CARGOTOML=%RUSTDIR%\Cargo.toml"
set "CARGOLOCK=%RUSTDIR%\Cargo.lock"
set "DLL=%OUT%\HookIPCore.dll"
set "FORCE="
for %%a in (%*) do (
  if /i "%%a"=="force" (set "FORCE=1") else (
    echo ERROR: unknown argument "%%a" - valid: force
    exit /b 2
  )
)
if not exist "%OUT%" mkdir "%OUT%" >nul 2>&1

if not defined FORCE if exist "%DLL%" (
  set "STALE="
  call :newer_than_out "%RUSTLIB%"
  if not errorlevel 1 set "STALE=1"
  for %%s in ("%RUSTDIR%\src\*.rs") do (
    call :newer_than_out "%%~fs"
    if not errorlevel 1 set "STALE=1"
  )
  call :newer_than_out "%CARGOTOML%"
  if not errorlevel 1 set "STALE=1"
  if exist "%CARGOLOCK%" (
    call :newer_than_out "%CARGOLOCK%"
    if not errorlevel 1 set "STALE=1"
  )
  call :newer_than_out "%~f0"
  if not errorlevel 1 set "STALE=1"
  if not defined STALE (
    echo Core: already up to date ^(%OUT%^) - use "build_core.bat force" to rebuild.
    exit /b 0
  )
)

where cargo >nul 2>&1
if not errorlevel 1 goto have_cargo
if defined CARGO_HOME if exist "%CARGO_HOME%\bin\cargo.exe" set "PATH=%CARGO_HOME%\bin;%PATH%"
if exist "%USERPROFILE%\.cargo\bin\cargo.exe" set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
where cargo >nul 2>&1
if errorlevel 1 (
  echo FAILED: cargo not found - install Rust ^(https://rustup.rs^).
  exit /b 1
)
:have_cargo

rem stale output must never survive a failed build
if exist "%DLL%" (
  del /q "%DLL%" 2>nul
  if exist "%DLL%" (
    echo FAILED: cannot remove the stale %DLL% ^(locked by a running process?^).
    exit /b 1
  )
)
set "CARGO_TARGET_DIR="
set "CARGO_BUILD_TARGET="
pushd "%RUSTDIR%" >nul
echo Building HookIPCore.dll ^(Rust^)...
cargo test --offline --target-dir "%RUSTDIR%\target"
if errorlevel 1 (
  popd >nul
  echo FAILED: Rust core unit tests failed.
  exit /b 1
)
cargo build --release --offline --target-dir "%RUSTDIR%\target"
if errorlevel 1 (
  popd >nul
  echo FAILED: Rust core DLL build failed.
  exit /b 1
)
popd >nul
if not exist "%RUSTDIR%\target\release\hookip_core.dll" (
  echo FAILED: cargo did not produce hookip_core.dll.
  exit /b 1
)
set "COPY_TRIES=0"
:copy_retry
copy /y "%RUSTDIR%\target\release\hookip_core.dll" "%DLL%" >nul 2>&1
if not errorlevel 1 goto copy_ok
set /a COPY_TRIES+=1
if %COPY_TRIES% GEQ 30 (
  echo FAILED: could not copy the Rust core DLL to %DLL% ^(locked after 30 tries^).
  exit /b 1
)
ping -n 2 127.0.0.1 >nul
goto copy_retry
:copy_ok
rem stamp the copy as built now (copy /y preserves cargo's older mtime)
if exist "%DLL%" copy /b "%DLL%"+,, "%DLL%" >nul 2>&1
exit /b 0

rem ---- helper: is %~1 STRICTLY newer than the built DLL? ---------------
rem xcopy /D copies when the source timestamp is newer than the target;
rem equal timestamps mean "up to date", matching test_rust_core's staleness
:newer_than_out
if not exist "%DLL%" exit /b 0
set "NTO_FOUND="
for /f "delims=" %%l in ('xcopy "%~1" "%DLL%" /D /L /Y 2^>nul ^| findstr /i /c:"%~nx1"') do set "NTO_FOUND=1"
if defined NTO_FOUND exit /b 0
exit /b 1
