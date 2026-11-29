@echo off
rem Builds the portable HookIP_<arch>.exe with PyInstaller.
rem Make sure assets\hookip.ico exists before building.
rem
rem   build_exe.bat          = the PUBLISHED build: blue icon, HookIP_<arch>.exe
rem   build_exe.bat test     = the LOCAL TEST build: orange icon,
rem                            HookIP-Test_<arch>.exe — visually distinct
rem                            so it can never be mistaken for (or uploaded
rem                            over) the published GitHub version.
setlocal
cd /d "%~dp0.."

python -c "import PyInstaller" 2>nul || python -m pip install pyinstaller

rem Detect architecture for the output name
set ARCH=x64
if /i "%PROCESSOR_ARCHITECTURE%"=="ARM64" set ARCH=ARM64

rem Build variant: default = published (blue icon); arg "test" = the
rem orange test icon under a -Test exe name (the app detects the -Test
rem name at runtime and uses the orange icon + TEST title marker itself)
set EXE_NAME=HookIP_%ARCH%
set ICON=assets\hookip.ico
if /i "%~1"=="test" (
  set EXE_NAME=HookIP-Test_%ARCH%
  set ICON=assets\hookip_test.ico
)

python -m PyInstaller --onefile --windowed --clean ^
  --name "%EXE_NAME%" ^
  --icon %ICON% ^
  --version-file packaging\version_info.txt ^
  --add-data "%ICON%;assets" ^
  --add-data "assets\hookip_32.png;assets" ^
  --hidden-import hookip ^
  --hidden-import hookip.app ^
  --hidden-import hookip.config ^
  --hidden-import hookip.dnsmsg ^
  --hidden-import hookip.doh ^
  --hidden-import hookip.logutil ^
  --hidden-import hookip.proxy ^
  --hidden-import hookip.tlsfrag ^
  --hidden-import hookip.watchdog ^
  --hidden-import hookip.winproxy ^
  --hidden-import hookip.notify ^
  --hidden-import hookip.tray ^
  --hidden-import hookip.tooltips ^
  --hidden-import hookip.perf ^
  --hidden-import hookip.dataguard ^
  run_hookip.py

echo.
echo Done: dist\%EXE_NAME%.exe
endlocal
