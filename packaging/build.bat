@echo off
REM Builds the desktop app in .venv-build: dist\SecurityAgent\SecurityAgent.exe (run from anywhere)
cd /d "%~dp0.."
call npm --prefix ui install || exit /b 1
call npm --prefix ui run build || exit /b 1
python -m venv .venv-build || exit /b 1
.venv-build\Scripts\python.exe -m pip install -r requirements.txt pyinstaller==6.22.3 || exit /b 1
.venv-build\Scripts\python.exe -m PyInstaller packaging\desktop.spec --noconfirm || exit /b 1
REM Third-party notices (plan 10.5): read from the packages just bundled, shipped by the installer
.venv-build\Scripts\python.exe packaging\gen_notices.py || exit /b 1
REM Installer (plan 8.3): needs Inno Setup 6 (winget install JRSoftware.InnoSetup); skipped when it is missing
set "ISCC="
for %%P in ("%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" "%ProgramFiles%\Inno Setup 6\ISCC.exe") do if exist %%P set "ISCC=%%~P"
if not defined ISCC goto noinno
.venv-build\Scripts\python.exe packaging\gen_installer_components.py || exit /b 1
"%ISCC%" packaging\installer.iss || exit /b %errorlevel%
exit /b 0
:noinno
echo Inno Setup 6 not found: dist\SecurityAgent is built, the installer was skipped.
