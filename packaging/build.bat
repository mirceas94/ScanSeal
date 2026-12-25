@echo off
REM Builds the desktop app in .venv-build: dist\ScanSeal\ScanSeal.exe (run from anywhere)
cd /d "%~dp0.."
call npm --prefix ui install || goto fail
call npm --prefix ui run build || goto fail
REM --clear: an old .venv-build from another Python keeps its old setuptools, which breaks PyInstaller on Python 3.12+
REM --upgrade-deps: the fresh venv gets the newest pip, so pip stops saying an update is available (updating your own pip does not reach this venv)
REM a window with an outdated PATH has no "python": the py launcher in C:\Windows still finds it
set "PY=python"
where python >nul 2>&1 || set "PY=py -3.13"
%PY% -m venv --clear --upgrade-deps .venv-build || goto fail
.venv-build\Scripts\python.exe -m pip install -r requirements.txt pyinstaller==6.22.3 || goto fail
REM PyInstaller empties dist\ScanSeal, which would delete the tools installed into a copy run from there: park them, put them back at the end
mkdir dist\_keep 2>nul
for %%D in (bin pytools) do if exist dist\ScanSeal\%%D move /y dist\ScanSeal\%%D dist\_keep\%%D >nul
if exist dist\ScanSeal\installed-tools.txt move /y dist\ScanSeal\installed-tools.txt dist\_keep >nul
.venv-build\Scripts\python.exe -m PyInstaller packaging\desktop.spec --noconfirm || goto fail
dist\ScanSeal\scanseal-cli.exe --help >nul || goto fail
REM Third-party notices (plan 10.5): read from the packages just bundled, shipped by the installer
.venv-build\Scripts\python.exe packaging\gen_notices.py || goto fail
REM Installer (plan 8.3): needs Inno Setup 6 (winget install JRSoftware.InnoSetup); skipped when it is missing
set "ISCC="
for %%P in ("%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" "%ProgramFiles%\Inno Setup 6\ISCC.exe") do if exist %%P set "ISCC=%%~P"
if not defined ISCC goto noinno
.venv-build\Scripts\python.exe packaging\gen_installer_components.py || goto fail
"%ISCC%" packaging\installer.iss || goto fail
call :restore
exit /b 0
:noinno
echo Inno Setup 6 not found: dist\ScanSeal is built, the installer was skipped.
call :restore
exit /b 0
:restore
REM after the installer is built, so the installer never ships tools that were only installed on this PC
if exist dist\_keep (
  for %%D in (bin pytools) do if exist dist\_keep\%%D move /y dist\_keep\%%D dist\ScanSeal\%%D >nul
  if exist dist\_keep\installed-tools.txt move /y dist\_keep\installed-tools.txt dist\ScanSeal >nul
  rmdir dist\_keep 2>nul
)
exit /b 0
:fail
call :restore
echo.
echo BUILD FAILED - see the error above.
echo %cmdcmdline% | find /i "/c" >nul && pause
exit /b 1
