@echo off
rem Build the optional native parser (x64) and its standalone C++ tests.
rem
rem   build_native.bat        = incremental: rebuilds only when a source is
rem                              newer than its output (the common case is
rem                              "already up to date", ~0 s instead of ~10 s)
rem   build_native.bat force  = unconditional rebuild
rem
rem THE DLL IS BUILT FROM RUST (native\hookip_native\src\lib.rs, a cdylib
rem exported under the C ABI in native\hookip_native.h). The C++ test exe
rem still exists: it is the CROSS-LANGUAGE bridge, linking the Rust DLL's
rem import library and calling the same symbols a C host would. It is
rem compiled ONCE (one /c pass) and linked against the DLL, so the test
rem suite exercises the SHIPPED artifact and not a second implementation.
rem
rem The import library is generated from a .def with LIBRARY HookIPNative:
rem Cargo names its import lib hookip_native.dll.lib, and the shipped file
rem must be HookIPNative.dll. Linking the raw Cargo .lib makes the exe
rem import "hookip_native.dll" and fail to start with 0xC0000135.
rem
rem /WX: a new warning fails the build instead of shipping silently.
setlocal EnableExtensions
set "ROOT=%~dp0.."
set "OUT=%ROOT%\native\build"
set "RUSTDIR=%ROOT%\native\hookip_native"
set "RUSTLIB=%RUSTDIR%\src\lib.rs"
rem ANY module under src\ is compiled into the crate (spark.rs is `mod
rem spark;` in lib.rs). Checking only lib.rs left a module edit looking
rem "up to date" - the same silent-stale failure this check exists to stop.
set "CARGOTOML=%RUSTDIR%\Cargo.toml"
set "CARGOLOCK=%RUSTDIR%\Cargo.lock"
set "HDR=%ROOT%\native\hookip_native.h"
set "TEST=%ROOT%\native\tests\test_native.cpp"
set "CPPSRC=%ROOT%\native\hookip_native.cpp"
set "DLL=%OUT%\HookIPNative.dll"
set "TESTEXE=%OUT%\test_native.exe"
set "TESTOBJ=%OUT%\test_native.obj"
set "IMPLIB=%OUT%\HookIPNative.lib"
set "DEFFILE=%OUT%\HookIPNative.def"
set "DEFLIST=%OUT%\HookIPNative.exports"
set "CPPDLL=%OUT%\HookIPNativeCpp.dll"
set "CPPDLLOBJ=%OUT%\HookIPNativeCpp.obj"
set "CPPIMPLIB=%OUT%\HookIPNativeCpp.lib"
set "CPPDEF=%OUT%\HookIPNativeCpp.def"
set "CPPTESTEXE=%OUT%\test_native_cpp.exe"
set "CPPTESTOBJ=%OUT%\test_native_cpp.obj"
set "FORCE="
for %%a in (%*) do (
  if /i "%%a"=="force" (set "FORCE=1") else (
    echo ERROR: unknown argument "%%a" - valid: force
    exit /b 2
  )
)
if not exist "%OUT%" mkdir "%OUT%" >nul 2>&1

rem ---- up-to-date check (before spending seconds on the compiler) ------
rem SELF-INVALIDATING: build_native.bat (a new flag, a new source file) used
rem to be invisible to the check, so a toolchain change shipped nothing and
rem the script still printed "already up to date". The script, the linker
rem defaults and the Python bridge contract are now inputs too.
if not defined FORCE if exist "%DLL%" if exist "%TESTEXE%" if exist "%CPPDLL%" if exist "%CPPTESTEXE%" (
  set "STALE="
  call :newer_than_out "%RUSTLIB%"
  if not errorlevel 1 set "STALE=1"
  rem every module compiled into the crate (spark.rs and any future one)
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
  call :newer_than_out "%HDR%"
  if not errorlevel 1 set "STALE=1"
  call :newer_than_out "%TEST%"
  if not errorlevel 1 set "STALE=1"
  call :newer_than_out "%CPPSRC%"
  if not errorlevel 1 set "STALE=1"
  call :newer_than_out "%~f0"
  if not errorlevel 1 set "STALE=1"
  if not defined STALE (
    echo Native: already up to date ^(%OUT%^) - use "build_native.bat force" to rebuild.
    rem still export the tool directory (build_exe.bat needs dumpbin)
    goto :export_tools
  )
)
:up_to_date

rem ---- toolchains -------------------------------------------------------
rem Rust builds the DLL; the MSVC tools build the C++ test exe and the
rem import library. Both are required.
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

rem ---- MSVC toolchain (cl / lib / link / dumpbin) -----------------------
rem cl is NOT on PATH in a plain terminal. The old code hardcoded two paths
rem for Visual Studio 18 (Community in Program Files, BuildTools in
rem Program Files x86): every other version/edition (17/2022, Professional,
rem Enterprise, a BuildTools in Program Files) failed with "cl.exe not
rem found". Ask vswhere for installations that actually carry the C++ tools,
rem fall back to the standard install roots, and enter vcvars64 (or
rem vcvarsall x64). An x86 developer prompt already owning cl is replaced
rem with the x64 environment too: /machine:x64 links and the test exe need
rem 64-bit tools.
where cl >nul 2>&1
if not errorlevel 1 if /i "%VSCMD_ARG_TGT_ARCH%"=="x64" goto have_cl
where cl >nul 2>&1
if not errorlevel 1 if not defined VSCMD_ARG_TGT_ARCH goto have_cl
call :find_vcvars
if defined VCVARS call "%VCVARS%" %VCVARS_ARGS% >nul 2>&1
where cl >nul 2>&1
if errorlevel 1 (
  echo FAILED: MSVC cl.exe not found - install "Desktop development with C++".
  exit /b 1
)
:have_cl

rem stale outputs must never survive a failed build (a previous DLL would
rem otherwise be packaged by build_exe.bat as if it were current)
del /q "%DLL%" "%TESTEXE%" "%CPPDLL%" "%CPPTESTEXE%" 2>nul

echo Building HookIPNative.dll ^(Rust^)...
rem DETERMINISTIC OUTPUT PATH: a caller environment that sets CARGO_TARGET_DIR
rem or CARGO_BUILD_TARGET moves the DLL away from target\release\, and the
rem build then failed with "cargo did not produce hookip_native.dll" even
rem though cargo succeeded. Clear both for this scope and pass --target-dir.
set "CARGO_TARGET_DIR="
set "CARGO_BUILD_TARGET="
pushd "%RUSTDIR%" >nul
cargo build --release --offline --target-dir "%RUSTDIR%\target"
if errorlevel 1 (
  popd >nul
  echo FAILED: Rust native DLL build failed.
  exit /b 1
)
popd >nul
if not exist "%RUSTDIR%\target\release\hookip_native.dll" (
  echo FAILED: cargo did not produce hookip_native.dll.
  exit /b 1
)
rem copy under the SHIPPING name the Python bridge and the header use.
rem RETRY: a test process in this workspace may hold the DLL open for a few
rem seconds (Windows refuses the overwrite while it is mapped). The del
rem above already removed the stale copy, so one failed copy would leave
rem NOTHING behind and the next incremental run would rebuild forever.
set "COPY_TRIES=0"
:copy_retry
copy /y "%RUSTDIR%\target\release\hookip_native.dll" "%DLL%" >nul 2>&1
if not errorlevel 1 goto copy_ok
set /a COPY_TRIES+=1
if %COPY_TRIES% GEQ 30 (
  echo FAILED: could not copy the Rust DLL to %DLL% ^(locked after 30 tries^).
  exit /b 1
)
rem 1 second between tries (ping -n 2 = one second, no sleep.exe dependency)
ping -n 2 127.0.0.1 >nul
goto copy_retry
:copy_ok
rem STAMP THE COPY AS BUILT NOW. `copy /y` keeps the SOURCE file's timestamp,
rem and cargo leaves target\release\hookip_native.dll at the time it last
rem COMPILED - so when a header edit rebuilds only the C++ test exe (the
rem header is not a cargo input), the pasted DLL stayed at the old
rem timestamp. The staleness check then saw header > DLL FOREVER and every
rem run rebuilt, printed "Building...", and never reached "already up to
rem date" (measured: the incremental path was dead after a header edit).
rem The copy IS the build step for this artifact, so its mtime must say so.
rem `copy /b FILE+,,` is cmd's touch: it re-writes the file's timestamp
rem without changing a byte (a plain `copy /b FILE+,,` with no destination
rem only works for a console handle; the explicit destination form is the
rem one that actually stamps the file).
if exist "%DLL%" copy /b "%DLL%"+,, "%DLL%" >nul 2>&1
rem (the C++ reference DLL is stamped at the end of this script, AFTER it
rem is rebuilt - stamping a not-yet-rebuilt file here would hide the new
rem source from the staleness check)

rem ---- import library with the SHIPPING DLL name ------------------------
rem Cargo's own import lib records "hookip_native.dll"; the exe would then
rem fail to start next to HookIPNative.dll. Regenerate it from a .def that
rem names HookIPNative. The SAME export list is reused for the C++ reference
rem DLL (HookIPNativeCpp.dll): both builds must export exactly the same C ABI.
> "%DEFLIST%" echo EXPORTS
for %%s in (
  hookip_fragment_chunk
  hookip_layout_cols
  hookip_load_level
  hookip_native_abi
  hookip_native_impl
  hookip_parse_client_hello
  hookip_plan
  hookip_plan_load
  hookip_plan_strategy
  hookip_resize_arm
  hookip_resize_available
  hookip_resize_end
  hookip_resize_install
  hookip_resize_phase
  hookip_resize_release
  hookip_resize_step
  hookip_resize_uninstall
  hookip_resize_warm
  hookip_selftest
  hookip_shade_clear
  hookip_shade_lookup
  hookip_shade_steps_tier
  hookip_shade_warm
  hookip_set_load
  hookip_set_tier
  hookip_tier
  hookip_shade_at
  hookip_shades_fill
  hookip_shades_pack
  hookip_spark_clear
  hookip_spark_frame
  hookip_spark_peak
  hookip_spark_push
  hookip_spark_ring_frame
  hookip_spark_ring_info
  hookip_spark_ring_peak
  hookip_spark_ring_sig
  hookip_split_copy
  hookip_spring01
) do >> "%DEFLIST%" echo     %%s
> "%DEFFILE%" echo LIBRARY HookIPNative
type "%DEFLIST%" >> "%DEFFILE%"
lib /nologo /machine:x64 /def:"%DEFFILE%" /out:"%IMPLIB%"
if errorlevel 1 (
  echo FAILED: could not build the import library.
  exit /b 1
)

echo Building C++ parser tests ^(against the Rust DLL^)...
pushd "%OUT%" >nul
cl /nologo /std:c++17 /O2 /EHsc /MT /W4 /WX /DHOOKIP_EXPECT_IMPL=2 /c /Fo:"%TESTOBJ%" "%TEST%"
if errorlevel 1 (
  popd >nul
  echo FAILED: C++ test object build failed.
  exit /b 1
)
popd >nul
pushd "%OUT%" >nul
cl /nologo /EHsc /MT /Fe:"%TESTEXE%" "%TESTOBJ%" "%IMPLIB%" /link /INCREMENTAL:NO
popd >nul
if errorlevel 1 (
  echo FAILED: C++ test build failed.
  exit /b 1
)

rem ---- the C++ REFERENCE implementation: the SAME exports, built as a DLL --
rem The shipped helper is the Rust DLL. The C++ reference (hookip_native.cpp)
rem implements the same ABI (parser, planner, shader, layout AND the full
rem Direct2D/DirectWrite resize preview) so the two are supported in
rem combination: the SAME test suite is compiled a second time with
rem /DHOOKIP_EXPECT_IMPL=1 and linked against HookIPNativeCpp.lib, and the
rem Python cross-language bridge test (tests/test_native.py) checks the C++
rem DLL against the Rust DLL as well.
echo Building HookIPNativeCpp.dll ^(C++ reference^)...
> "%CPPDEF%" echo LIBRARY HookIPNativeCpp
type "%DEFLIST%" >> "%CPPDEF%"
rem The reference DLL links the Win32 import libraries (user32 + gdi32) and
rem STILL has no d2d1.lib / dwrite.lib: Direct2D and DirectWrite are reached
rem through LoadLibrary + GetProcAddress exactly like the Rust build.
cl /nologo /std:c++17 /O2 /EHsc /MT /W4 /WX /LD /Fe:"%CPPDLL%" /Fo:"%CPPDLLOBJ%" "%CPPSRC%" /link user32.lib gdi32.lib /IMPLIB:"%CPPIMPLIB%" /DEF:"%CPPDEF%" /INCREMENTAL:NO /SUBSYSTEM:WINDOWS
if errorlevel 1 (
  echo FAILED: C++ reference DLL build failed.
  exit /b 1
)
rem stamp the freshly built reference DLL (same reason as the Rust copy
rem above: a stale timestamp makes the incremental check rebuild forever)
if exist "%CPPDLL%" copy /b "%CPPDLL%"+,, "%CPPDLL%" >nul 2>&1
cl /nologo /std:c++17 /O2 /EHsc /MT /W4 /WX /DHOOKIP_EXPECT_IMPL=1 /c /Fo:"%CPPTESTOBJ%" "%TEST%"
if errorlevel 1 (
  echo FAILED: C++ test object ^(reference^) build failed.
  exit /b 1
)
pushd "%OUT%" >nul
cl /nologo /EHsc /MT /Fe:"%CPPTESTEXE%" "%CPPTESTOBJ%" "%CPPIMPLIB%" /link /INCREMENTAL:NO
popd >nul
if errorlevel 1 (
  echo FAILED: C++ test build ^(reference^) failed.
  exit /b 1
)
rem STAMP THE LAST OUTPUTS: the staleness check compares every source
rem against BOTH DLLs and BOTH test exes, and the reference exe is the
rem very last thing written - a source edited in the same second it
rem started compiling (or a linker that keeps an old timestamp) would
rem otherwise compare EQUAL to the output and rebuild the whole script
rem again on the next run. The build just succeeded, so every output is
rem current by definition; stamping them says so.
if exist "%DLL%" copy /b "%DLL%"+,, "%DLL%" >nul 2>&1
if exist "%CPPDLL%" copy /b "%CPPDLL%"+,, "%CPPDLL%" >nul 2>&1
if exist "%TESTEXE%" copy /b "%TESTEXE%"+,, "%TESTEXE%" >nul 2>&1
if exist "%CPPTESTEXE%" copy /b "%CPPTESTEXE%"+,, "%CPPTESTEXE%" >nul 2>&1

if not exist "%DLL%" (
  echo FAILED: %DLL% was not produced.
  exit /b 1
)
if not exist "%TESTEXE%" (
  echo FAILED: %TESTEXE% was not produced.
  exit /b 1
)
if not exist "%CPPDLL%" (
  echo FAILED: %CPPDLL% was not produced.
  exit /b 1
)
if not exist "%CPPTESTEXE%" (
  echo FAILED: %CPPTESTEXE% was not produced.
  exit /b 1
)
rem ---- run BOTH compiled native suites (the build proves itself) --------
rem The two test exes import the DLL through the import library generated
rem from the shared .def list: a successful start proves every listed export
rem exists in that DLL and that the DLL's architecture matches this x64
rem build. The suites then exercise the parser, planners, shader, layout,
rem spring, spark, split_copy and the resize refusal contract. A failure
rem deletes all four outputs so the next run cannot skip the failed build as
rem "already up to date".
echo Running native tests ^(Rust DLL^)...
pushd "%OUT%" >nul
"%TESTEXE%" > "%OUT%\test_native.log" 2>&1
if errorlevel 1 (
  popd >nul
  echo FAILED: test_native.exe reported failures ^(Rust DLL^).
  type "%OUT%\test_native.log"
  del /q "%OUT%\test_native.log" 2>nul
  del /q "%DLL%" "%TESTEXE%" "%CPPDLL%" "%CPPTESTEXE%" 2>nul
  exit /b 1
)
echo Running native tests ^(C++ reference DLL^)...
"%CPPTESTEXE%" > "%OUT%\test_native_cpp.log" 2>&1
if errorlevel 1 (
  popd >nul
  echo FAILED: test_native_cpp.exe reported failures ^(C++ reference^).
  type "%OUT%\test_native_cpp.log"
  del /q "%OUT%\test_native_cpp.log" 2>nul
  del /q "%DLL%" "%TESTEXE%" "%CPPDLL%" "%CPPTESTEXE%" 2>nul
  exit /b 1
)
popd >nul
del /q "%OUT%\test_native.log" "%OUT%\test_native_cpp.log" 2>nul
echo Done: %DLL%
echo Done: %TESTEXE%
echo Done: %CPPDLL%
echo Done: %CPPTESTEXE%
rem ---- export the tool directory to the CALLER ---------------------------
rem build_exe.bat verifies the DLL exports with dumpbin, and PATH is a
rem SNAPSHOT copied at process start: a PATH change made inside this script
rem never reaches the parent. The DIRECTORY therefore travels back as an
rem ordinary variable (the caller puts it on its own PATH).
rem
rem THE endlocal IS THE POINT: this script opens its own environment scope
rem at the top, so a value written here is discarded on exit. endlocal puts
rem the CALLER's block back and the set after it lands THERE (%-expansion
rem happens before the line runs, so the inner value survives).
:export_tools
rem export the directory ONCE whether the build ran or was skipped: the
rem endlocal restores the CALLER's scope and the set after it lands
rem there (a second export anywhere else would double the PATH prefix
rem on every repeated build).
call :find_dumpbin_dir
endlocal & set "VC_BIN_DIR=%VC_LOCAL%" & exit /b 0

rem ---- helper: locate the vcvars script for the newest Visual Studio ----
rem Any edition/version: vswhere lists installations with the C++ workload
rem first, then every installation; :check_vcvars accepts the first one
rem that ships vcvars64.bat (or vcvarsall.bat, called with x64).
:find_vcvars
set "VCVARS="
set "VCVARS_ARGS="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
  for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2^>nul`) do call :check_vcvars "%%i"
)
if defined VCVARS goto :eof
if exist "%VSWHERE%" (
  for /f "usebackq delims=" %%i in (`"%VSWHERE%" -all -products * -property installationPath 2^>nul`) do call :check_vcvars "%%i"
)
if defined VCVARS goto :eof
for %%r in ("%ProgramFiles%\Microsoft Visual Studio" "%ProgramFiles(x86)%\Microsoft Visual Studio") do (
  for /d %%p in ("%%~r\*") do (
    for /d %%e in ("%%~p\*") do call :check_vcvars "%%~e"
  )
)
goto :eof

:check_vcvars
if defined VCVARS goto :eof
if exist "%~1\VC\Auxiliary\Build\vcvars64.bat" (
  set "VCVARS=%~1\VC\Auxiliary\Build\vcvars64.bat"
  set "VCVARS_ARGS="
  goto :eof
)
if exist "%~1\VC\Auxiliary\Build\vcvarsall.bat" (
  set "VCVARS=%~1\VC\Auxiliary\Build\vcvarsall.bat"
  set "VCVARS_ARGS=x64"
  goto :eof
)
goto :eof

rem ---- helper: locate the directory holding dumpbin.exe -----------------
rem build_exe.bat's export-manifest check needs dumpbin. In a plain terminal
rem (no Developer Command Prompt) it is NOT on PATH, so the OLD incremental
rem path exported an empty directory and build_exe.bat printed "NOTE:
rem dumpbin unavailable - export names not verified" and shipped a DLL
rem whose exports nobody checked. That is a silent false pass: the check
rem only ever ran on a rebuild that happened to load vcvars first. Ask the
rem standard places, in order: PATH, every VS installation vswhere reports
rem (the newest that has the C++ tools first), then the usual Visual Studio
rem directories.
:find_dumpbin_dir
set "VC_LOCAL="
for /f "delims=" %%d in ('where dumpbin 2^>nul') do if not defined VC_LOCAL set "VC_LOCAL=%%~dpd"
if defined VC_LOCAL goto :eof
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
  for /f "usebackq delims=" %%i in (`"%VSWHERE%" -all -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2^>nul`) do (
    for /d %%v in ("%%i\VC\Tools\MSVC\*") do (
      if not defined VC_LOCAL if exist "%%v\bin\Hostx64\x64\dumpbin.exe" set "VC_LOCAL=%%v\bin\Hostx64\x64\"
    )
  )
)
if defined VC_LOCAL goto :eof
if exist "%VSWHERE%" (
  for /f "usebackq delims=" %%i in (`"%VSWHERE%" -all -products * -property installationPath 2^>nul`) do (
    for /d %%v in ("%%i\VC\Tools\MSVC\*") do (
      if not defined VC_LOCAL if exist "%%v\bin\Hostx64\x64\dumpbin.exe" set "VC_LOCAL=%%v\bin\Hostx64\x64\"
    )
  )
)
if defined VC_LOCAL goto :eof
for %%r in ("%ProgramFiles%\Microsoft Visual Studio" "%ProgramFiles(x86)%\Microsoft Visual Studio") do (
  for /d %%p in ("%%~r\*") do (
    for /d %%e in ("%%~p\*") do (
      for /d %%v in ("%%~e\VC\Tools\MSVC\*") do (
        if not defined VC_LOCAL if exist "%%v\bin\Hostx64\x64\dumpbin.exe" set "VC_LOCAL=%%v\bin\Hostx64\x64\"
      )
    )
  )
)
goto :eof

rem ---- helper: is %1 newer than ANY of the four outputs? ---------------
rem
rem WHY THIS IS NOT %%~tf ANY MORE. `for %%f in (file) do %%~tf` returns a
rem LOCALE-FORMATTED timestamp. On a 12-hour locale that is
rem "12/18/2026 12:30:00 PM" - an AM/PM suffix and a 12-hour clock - and
rem `if "%A%" GTR "%B%"` compares those as TEXT. "12:30:00 PM" therefore
rem sorts ABOVE "1:00:00 PM" (measured: the batch said NEWER for a source
rem stamped 12:30 PM against a DLL stamped 1:00 PM), so a source edited in
rem the afternoon looked OLDER than a helper built at lunchtime: the script
rem printed "already up to date" and left a STALE HookIPNative.dll in place,
rem which is exactly how a native fix silently fails to ship. The same
rem inversion happens across the 12 <-> 1 boundary and AM <-> PM.
rem
rem xcopy /D does the file-time comparison itself (no locale parsing, and it
rem compares the real timestamp, not the text), and /L only LISTS what it
rem would copy: the source's own name appears in the output when, and only
rem when, the source is newer than that output. The filename is not
rem localized, so matching it is safe on any UI language.
rem
rem ALL FOUR OUTPUTS ARE COMPARED (the shipped Rust DLL, its test exe, the
rem C++ reference DLL and the reference test exe), matching the stamping at
rem the end of this script. The old check compared only the Rust pair, so a
rem stale/missing reference artifact could survive the incremental guard.
rem NO %%~tf TEXT COMPARISON: cmd's %%~tf has MINUTE precision on this
rem system ("12/23/2026 07:45 PM" - no seconds), so the old timestamp-text
rem equality check said "equal" for any source edited in the same minute
rem the build finished - even when the source was 50 s older than the
rem output. Every rapid second build therefore rebuilt from scratch (~10 s)
rem instead of printing "already up to date". xcopy /D compares the real
rem file times: exact equality is NOT newer (measured), and even +100 ms is
rem newer, so it handles the same-second edit that the text check was meant
rem to catch, without the minute-level false stale.
:newer_than_out
set "NTO_STALE="
for %%o in ("%DLL%" "%TESTEXE%" "%CPPDLL%" "%CPPTESTEXE%") do call :newer_than_one "%~1" "%%~o"
if defined NTO_STALE exit /b 0
exit /b 1

:newer_than_one
for /f "delims=" %%l in ('xcopy "%~1" "%~2" /D /L /Y 2^>nul ^| findstr /i /c:"%~nx1"') do set "NTO_STALE=1"
exit /b 0
