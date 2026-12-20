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
set "HDR=%ROOT%\native\hookip_native.h"
set "TEST=%ROOT%\native\tests\test_native.cpp"
set "DLL=%OUT%\HookIPNative.dll"
set "TESTEXE=%OUT%\test_native.exe"
set "TESTOBJ=%OUT%\test_native.obj"
set "IMPLIB=%OUT%\HookIPNative.lib"
set "DEFFILE=%OUT%\HookIPNative.def"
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
if not defined FORCE if exist "%DLL%" if exist "%TESTEXE%" (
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
  call :newer_than_out "%HDR%"
  if not errorlevel 1 set "STALE=1"
  call :newer_than_out "%TEST%"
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
if exist "%USERPROFILE%\.cargo\bin\cargo.exe" set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
where cargo >nul 2>&1
if errorlevel 1 (
  echo FAILED: cargo not found - install Rust ^(https://rustup.rs^).
  exit /b 1
)
:have_cargo

where cl >nul 2>&1
if not errorlevel 1 goto have_cl
if exist "%ProgramFiles%\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" call "%ProgramFiles%\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" call "%ProgramFiles(x86)%\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
where cl >nul 2>&1
if errorlevel 1 (
  echo FAILED: MSVC cl.exe not found - install "Desktop development with C++".
  exit /b 1
)
:have_cl

rem stale outputs must never survive a failed build (a previous DLL would
rem otherwise be packaged by build_exe.bat as if it were current)
del /q "%DLL%" "%TESTEXE%" 2>nul

echo Building HookIPNative.dll ^(Rust^)...
pushd "%RUSTDIR%" >nul
cargo build --release --offline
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

rem ---- import library with the SHIPPING DLL name ------------------------
rem Cargo's own import lib records "hookip_native.dll"; the exe would then
rem fail to start next to HookIPNative.dll. Regenerate it from a .def that
rem names HookIPNative.
> "%DEFFILE%" echo LIBRARY HookIPNative
>> "%DEFFILE%" echo EXPORTS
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
  hookip_spark_frame
  hookip_spark_peak
  hookip_split_copy
  hookip_spring01
) do >> "%DEFFILE%" echo     %%s
lib /nologo /machine:x64 /def:"%DEFFILE%" /out:"%IMPLIB%"
if errorlevel 1 (
  echo FAILED: could not build the import library.
  exit /b 1
)

echo Building C++ parser tests...
pushd "%OUT%" >nul
cl /nologo /std:c++17 /O2 /EHsc /MT /W4 /WX /c /Fo:"%TESTOBJ%" "%TEST%"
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

if not exist "%DLL%" (
  echo FAILED: %DLL% was not produced.
  exit /b 1
)
if not exist "%TESTEXE%" (
  echo FAILED: %TESTEXE% was not produced.
  exit /b 1
)
echo Done: %DLL%
echo Done: %TESTEXE%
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
call :find_dumpbin_dir
endlocal & set "VC_BIN_DIR=%VC_LOCAL%" & exit /b 0

rem ---- helper: locate the directory holding dumpbin.exe -----------------
rem build_exe.bat's export-manifest check needs dumpbin. In a plain terminal
rem (no Developer Command Prompt) it is NOT on PATH, so the OLD incremental
rem path exported an empty directory and build_exe.bat printed "NOTE:
rem dumpbin unavailable - export names not verified" and shipped a DLL
rem whose exports nobody checked. That is a silent false pass: the check
rem only ever ran on a rebuild that happened to load vcvars first. Ask the
rem standard places, in order: PATH, the VS install vswhere reports, then
rem the usual Visual Studio directories.
:find_dumpbin_dir
set "VC_LOCAL="
for /f "delims=" %%d in ('where dumpbin 2^>nul') do if not defined VC_LOCAL set "VC_LOCAL=%%~dpd"
if defined VC_LOCAL goto :eof
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
  for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -property installationPath 2^>nul`) do (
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

rem ---- helper: is %1 newer than either output? --------------------------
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
:newer_than_out
rem EQUAL COUNTS AS STALE. A source written in the SAME SECOND the helper
rem finished (an edit right after a build - measured in this workspace)
rem compares as equal, and "strictly newer" said "up to date": rebuild is
rem the safe direction. An exact string match is safe here even on a
rem 12-hour locale, because both sides use the same formatter.
for %%f in ("%~1") do set "SRC_TS=%%~tf"
for %%f in ("%DLL%") do set "DLL_TS=%%~tf"
for %%f in ("%TESTEXE%") do set "TEST_TS=%%~tf"
if "%SRC_TS%"=="%DLL_TS%" exit /b 0
if "%SRC_TS%"=="%TEST_TS%" exit /b 0
for %%o in ("%DLL%" "%TESTEXE%") do (
  for /f "delims=" %%l in ('xcopy "%~1" "%%~o" /D /L /Y 2^>nul ^| findstr /i /c:"%~nx1"') do exit /b 0
)
exit /b 1
