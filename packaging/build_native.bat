@echo off
rem Build the optional native parser (x64) and its standalone C++ tests.
rem
rem   build_native.bat        = incremental: rebuilds only when a source is
rem                              newer than its output (the common case is
rem                              "already up to date", ~0 s instead of ~10 s)
rem   build_native.bat force  = unconditional rebuild
rem
rem The DLL and the test exe share ONE compiled object. The old script
rem compiled hookip_native.cpp twice (once for each link), doubling an
rem /O2 /GL /LTCG build for nothing.
rem /WX: a new warning fails the build instead of shipping silently.
setlocal EnableExtensions
set "ROOT=%~dp0.."
set "OUT=%ROOT%\native\build"
set "SRC=%ROOT%\native\hookip_native.cpp"
set "HDR=%ROOT%\native\hookip_native.h"
set "TEST=%ROOT%\native\tests\test_native.cpp"
set "DLL=%OUT%\HookIPNative.dll"
set "TESTEXE=%OUT%\test_native.exe"
set "OBJ=%OUT%\hookip_native.obj"
set "TESTOBJ=%OUT%\test_native.obj"
set "FORCE="
for %%a in (%*) do (
  if /i "%%a"=="force" (set "FORCE=1") else (
    echo ERROR: unknown argument "%%a" - valid: force
    exit /b 2
  )
)
if not exist "%OUT%" mkdir "%OUT%" >nul 2>&1

rem ---- up-to-date check (before spending 10 s on the compiler) --------
rem SELF-INVALIDATING: build_native.bat (a new flag, a new source file) used
rem to be invisible to the check, so a toolchain change shipped nothing and
rem the script still printed "already up to date". The script, the linker
rem defaults and the Python bridge contract are now inputs too.
if not defined FORCE if exist "%DLL%" if exist "%TESTEXE%" (
  set "STALE="
  call :newer_than_out "%SRC%"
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
    set "VC_LOCAL="
    for /f "delims=" %%d in ('where dumpbin 2^>nul') do if not defined VC_LOCAL set "VC_LOCAL=%%~dpd"
    endlocal & set "VC_BIN_DIR=%VC_LOCAL%" & exit /b 0
  )
)
:up_to_date

rem ---- toolchain ------------------------------------------------------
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

echo Building HookIPNative.dll...
pushd "%OUT%" >nul
cl /nologo /std:c++17 /O2 /GL /EHsc /MT /W4 /WX /c /Fo:"%OBJ%" "%SRC%"
popd >nul
if errorlevel 1 (
  echo FAILED: native DLL object build failed.
  exit /b 1
)
pushd "%OUT%" >nul
cl /nologo /EHsc /MT /LD /Fe:"%DLL%" "%OBJ%" /link /LTCG /INCREMENTAL:NO
popd >nul
if errorlevel 1 (
  echo FAILED: native DLL build failed.
  exit /b 1
)

echo Building C++ parser tests...
pushd "%OUT%" >nul
cl /nologo /std:c++17 /O2 /GL /EHsc /MT /W4 /WX /c /Fo:"%TESTOBJ%" "%TEST%"
if errorlevel 1 (
  popd >nul
  echo FAILED: C++ test object build failed.
  exit /b 1
)
cl /nologo /EHsc /MT /Fe:"%TESTEXE%" "%TESTOBJ%" "%OBJ%" /link /LTCG /INCREMENTAL:NO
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
set "VC_LOCAL="
for /f "delims=" %%d in ('where dumpbin 2^>nul') do if not defined VC_LOCAL set "VC_LOCAL=%%~dpd"
endlocal & set "VC_BIN_DIR=%VC_LOCAL%" & exit /b 0

rem ---- helper: is %1 newer than the newest output? --------------------
:newer_than_out
for %%f in ("%~1") do set "SRC_TS=%%~tf"
for %%f in ("%DLL%") do set "DLL_TS=%%~tf"
for %%f in ("%TESTEXE%") do set "TEST_TS=%%~tf"
if "%SRC_TS%" GTR "%DLL_TS%" exit /b 0
if "%SRC_TS%" GTR "%TEST_TS%" exit /b 0
exit /b 1