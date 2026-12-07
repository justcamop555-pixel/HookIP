@echo off
rem Build the optional native parser (x64) and its standalone C++ tests.
setlocal EnableExtensions
set "ROOT=%~dp0.."
set "OUT=%ROOT%\native\build"
set "SRC=%ROOT%\native\hookip_native.cpp"
set "TEST=%ROOT%\native\tests\test_native.cpp"
if not exist "%OUT%" mkdir "%OUT%" >nul 2>&1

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
echo Building HookIPNative.dll...
pushd "%OUT%" >nul
cl /nologo /std:c++17 /O2 /GL /EHsc /MT /W4 /LD /Fe:"%OUT%\HookIPNative.dll" "%SRC%" /link /LTCG /INCREMENTAL:NO
popd >nul
if errorlevel 1 (
  echo FAILED: native DLL build failed.
  exit /b 1
)
echo Building C++ parser tests...
pushd "%OUT%" >nul
cl /nologo /std:c++17 /O2 /GL /EHsc /MT /W4 /Fe:"%OUT%\test_native.exe" "%TEST%" "%SRC%" /link /LTCG
popd >nul
if errorlevel 1 (
  echo FAILED: C++ test build failed.
  exit /b 1
)
echo Done: %OUT%\HookIPNative.dll
echo Done: %OUT%\test_native.exe
exit /b 0
