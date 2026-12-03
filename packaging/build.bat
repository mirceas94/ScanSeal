@echo off
REM Builds the desktop app in .venv-build: dist\ScanSeal\ScanSeal.exe (run from anywhere)
cd /d "%~dp0.."
call npm --prefix ui install || goto fail
call npm --prefix ui run build || goto fail
REM --clear: an old .venv-build from another Python keeps its old setuptools, which breaks PyInstaller on Python 3.12+
python -m venv --clear .venv-build || goto fail
.venv-build\Scripts\python.exe -m pip install -r requirements.txt pyinstaller==6.22.3 || goto fail
.venv-build\Scripts\python.exe -m PyInstaller packaging\desktop.spec --noconfirm || goto fail
REM Third-party notices (plan 10.5): read from the packages just bundled, shipped by the installer
.venv-build\Scripts\python.exe packaging\gen_notices.py || goto fail
REM Installer (plan 8.3): needs Inno Setup 6 (winget install JRSoftware.InnoSetup); skipped when it is missing
set "ISCC="
for %%P in ("%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" "%ProgramFiles%\Inno Setup 6\ISCC.exe") do if exist %%P set "ISCC=%%~P"
if not defined ISCC goto noinno
.venv-build\Scripts\python.exe packaging\gen_installer_components.py || goto fail
"%ISCC%" packaging\installer.iss || goto fail
exit /b 0
:noinno
echo Inno Setup 6 not found: dist\ScanSeal is built, the installer was skipped.
exit /b 0
:fail
echo.
echo BUILD FAILED - see the error above.
echo %cmdcmdline% | find /i "/c" >nul && pause
exit /b 1
