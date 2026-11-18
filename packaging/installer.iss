; Security Agent installer (plan 8.3). Build with packaging\build.bat, or by hand:
;   python packaging\gen_installer_components.py
;   ISCC packaging\installer.iss
; Output: dist\SecurityAgent-Setup.exe
; Per-user install (no admin needed for the app itself). The optional scanners come from winget / pip, chosen on the
; Components page; winget may still ask for administrator rights for some of them (Nmap, ZAP, Java).
; Java 17 or newer is a prerequisite: always checked after the app is copied, installed (Java 21) only when missing.
; Python 3.10 to 3.13 too (found in the registry, installed only when missing); each pip tool gets its own
; venv made from it, in {app}\pytools\<tool>, removed with the app.
; Also checked, and installed when missing: winget itself (registered, never downloaded), the WebView2 runtime, Git (Gitleaks).
; Up to 4 or more Windows permission prompts can appear (WebView2, Java, Git, Node.js, Nmap, ZAP), one per winget install.
; Silent install: SecurityAgent-Setup.exe /VERYSILENT /COMPONENTS="app,grp_dependency,grp_dependency\tool_trivy" (a tool needs its group listed too)

#ifndef AppVersion
  #define AppVersion "0.2.0"
#endif

[Setup]
AppId={{B7C2E4A1-5D3F-4E8A-9C61-2F0A7D9B3E45}
AppName=Security Agent
AppVersion={#AppVersion}
AppPublisher=Security Agent
DefaultDirName={autopf}\SecurityAgent
DefaultGroupName=Security Agent
PrivilegesRequired=lowest
; timestamped log in %TEMP%\Setup Log ... .txt: shows where the install minutes go (plan 10.15)
SetupLogging=yes
OutputDir=..\dist
OutputBaseFilename=SecurityAgent-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=icon.ico
; branded side panel and header image, three sizes each for 100%, 150% and 200% screen scaling (make_wizard_images.py)
WizardImageFile=wizard_side_164.bmp,wizard_side_246.bmp,wizard_side_328.bmp
WizardSmallImageFile=wizard_small_55.bmp,wizard_small_83.bmp,wizard_small_110.bmp
WizardImageStretch=no
UninstallDisplayIcon={app}\SecurityAgent.exe
DisableProgramGroupPage=yes
ArchitecturesInstallIn64BitMode=x64compatible

[Types]
Name: "full"; Description: "App and all scanners"
Name: "compact"; Description: "App only (add scanners later)"
Name: "custom"; Description: "Choose what to install"; Flags: iscustom

[Components]
#include "components.iss"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "..\dist\SecurityAgent\*"; DestDir: "{app}"; Components: app; Flags: recursesubdirs createallsubdirs ignoreversion; Excludes: "bin\*,pytools\*"
; bin and pytools hold tools installed on the build PC (plan 10.7, 10.10): users install their own from the app
Source: "..\LICENSE"; DestDir: "{app}"; Components: app; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Components: app; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Security Agent"; Filename: "{app}\SecurityAgent.exe"
Name: "{autodesktop}\Security Agent"; Filename: "{app}\SecurityAgent.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\SecurityAgent.exe"; Description: "Start Security Agent"; Flags: nowait postinstall skipifsilent

[Messages]
WelcomeLabel1=Welcome to Security Agent
WelcomeLabel2=This installs Security Agent on your computer.%n%nIt scans your own web apps, source code and servers for security problems. Everything runs on this computer: nothing is uploaded.%n%nOn the next pages you choose which scanners to add. Close other programs before you continue.
FinishedHeadingLabel=Security Agent is ready
; the default says "all of its components", which contradicts the checklist page (plan 10.12)
ConfirmUninstall=Remove %1 and the items you ticked?

[UninstallDelete]
Type: files; Name: "{app}\installed-tools.txt"
; only this subfolder, never all of {app}: the user chose that folder
Type: filesandordirs; Name: "{app}\pytools"
; tools the app downloaded itself (nuclei, httpx, trufflehog, dalfox: plan 10.10)
Type: filesandordirs; Name: "{app}\bin"

[Code]
type
  TTool = record
    Comp, Title, Kind, Pkg, Check, Install: String;
  end;

var
  Tools: array of TTool;
  Failed: String;

procedure AddTool(const Comp, Title, Kind, Pkg, Check, Install: String);
var
  n: Integer;
begin
  n := GetArrayLength(Tools);
  SetArrayLength(Tools, n + 1);
  Tools[n].Comp := Comp;
  Tools[n].Title := Title;
  Tools[n].Kind := Kind;
  Tools[n].Pkg := Pkg;
  Tools[n].Check := Check;
  Tools[n].Install := Install;
end;

#include "components_code.pas"

#include "wait_code.pas"

function RunCmd(const Cmd: String): Integer;
begin
  Result := WaitRun(Cmd);
end;

// installed-tools.txt lists only what this installer put on the computer: the uninstaller (plan 8.4) reads it
// and never removes a tool the user already had.
procedure Remember(const Line: String);
var
  Path: String;
  Old: AnsiString;
begin
  Path := ExpandConstant('{app}\installed-tools.txt');
  if not LoadStringFromFile(Path, Old) then
    Old := '';
  if Pos(Line, String(Old)) = 0 then
    SaveStringToFile(Path, Line + #13#10, True);
end;

function ExecRc(const Exe, Params: String): Integer;
var
  rc: Integer;
begin
  if IsUninstaller then
  begin
    if not Exec(Exe, Params, '', SW_HIDE, ewWaitUntilTerminated, rc) then
      rc := -1;
    Result := rc;
  end
  else
    Result := WaitRun('"' + Exe + '" ' + Params);
end;

// Packages another install brings along (plan 10.11): Temurin 17 is a winget dependency of ZAP, Npcap comes with Nmap,
// the py launcher with Python. Recorded only when absent before that install, like every other line.
function CompanionPresent(const Pkg: String): Boolean;
begin
  if Pkg = '' then
    Result := False
  else if Pkg = NPCAP_PKG then
    Result := FileExists(ExpandConstant('{commonpf64}\Npcap\uninstall.exe'))
  else
    Result := RunCmd('winget list --id ' + Pkg + ' --exact >nul 2>&1') = 0;
end;

function CompanionOf(const Pkg: String): String;
begin
  if Pkg = NMAP_PKG then Result := NPCAP_PKG
  else if Pkg = ZAP_PKG then Result := TEMURIN_PKG
  else if Pkg = PY_PKG then Result := PYLAUNCHER_PKG
  else Result := '';
end;

procedure RememberCompanion(const Pkg: String; Before: Boolean);
var
  C: String;
begin
  C := CompanionOf(Pkg);
  if (C = '') or Before or not CompanionPresent(C) then
    Exit;
  if C = NPCAP_PKG then
    Remember('exe|' + NPCAP_PKG + '|Npcap')
  else if C = TEMURIN_PKG then
    Remember('winget|' + TEMURIN_PKG + '|Java 17 (Temurin, came with ZAP)')
  else
    Remember('winget|' + PYLAUNCHER_PKG + '|Python Launcher');
end;

// ---- Prerequisites: each is checked first and installed only when missing ---------------------------------------
// Everything below installs through winget, so winget is checked once, first. Order in InstallTools: winget, WebView2,
// Java, Python, Git, then the scanners. Each winget install can show its own Windows permission prompt.
var
  WingetOk: Boolean;
  JavaDeferred: Boolean;   // no Java yet, ZAP ticked: its Temurin 17 may be enough (EnsureJava)

// Exit codes are small; -2 means "winget is missing": already reported once, so callers add no line of their own.
function WingetRun(const Cmd: String): Integer;
begin
  if WingetOk then
    Result := RunCmd(Cmd)
  else
    Result := -2;
end;

procedure EnsureWinget;
begin
  if not WizardSilent then
    WizardForm.StatusLabel.Caption := 'Checking for winget (Windows Package Manager)...';
  WingetOk := RunCmd('winget --version >nul 2>&1') = 0;
  if not WingetOk then
  begin
    // App Installer is often there but not registered for this user (a fresh profile): register it, no download
    Log('winget not found: registering App Installer');
    ExecRc('powershell.exe', '-NoProfile -ExecutionPolicy Bypass -Command "Add-AppxPackage -RegisterByFamilyName -MainPackage Microsoft.DesktopAppInstaller_8wekyb3d8bbwe"');
    WingetOk := RunCmd('winget --version >nul 2>&1') = 0;
  end;
  if not WingetOk then
  begin
    Failed := Failed + '- winget (Windows Package Manager) was not found, so nothing that comes from winget could be installed' + #13#10 +
              '  (WebView2, Java, Python, Git and the scanners, unless they were already there).' + #13#10 +
              '  Install "App Installer" from the Microsoft Store (https://apps.microsoft.com/detail/9nblggh4nns1), then open' + #13#10 +
              '  Security Agent and use the Setup screen.' + #13#10;
    Log('FAILED winget not found');
  end;
end;

// Asks the app itself (--check-java, --check-webview2): one source of truth for what counts as installed. Run directly,
// not through cmd, so the path needs no quoting tricks.
function AppCheck(const Flag: String): Boolean;
begin
  Result := ExecRc(ExpandConstant('{app}\SecurityAgent.exe'), Flag) = 0;
end;

// The app's own check (tools/registry.find_java): any Java 17 or newer, on PATH or in the usual JDK folders.
// An old Java 8 does not count.
function JavaFound: Boolean;
begin
  Result := AppCheck('--check-java');
end;

// The app window cannot open without the WebView2 runtime. Not recorded for the uninstaller: other programs use it.
procedure EnsureWebView2;
var
  rc: Integer;
begin
  if not WizardSilent then
    WizardForm.StatusLabel.Caption := 'Checking for the WebView2 runtime...';
  if AppCheck('--check-webview2') then
  begin
    Log('WebView2 runtime found, left as it is.');
    Exit;
  end;
  Log('No WebView2 runtime found: installing ' + WV2_PKG);
  if not WizardSilent then
    WizardForm.StatusLabel.Caption := 'Installing the WebView2 runtime (Windows may ask for permission)...';
  rc := WingetRun(WV2_INSTALL);
  if AppCheck('--check-webview2') or (rc = -2) then
    Exit;
  Failed := Failed + '- WebView2 runtime (the app window needs it): code ' + IntToStr(rc) + #13#10 + '  Install it by hand: ' + WV2_INSTALL + #13#10;
  Log('FAILED WebView2 code ' + IntToStr(rc));
end;

// Gitleaks reads the git history through git. winget puts Git in Program Files, which this process cannot see on its PATH yet.
function GitFound: Boolean;
begin
  Result := (RunCmd('git --version >nul 2>&1') = 0) or FileExists(ExpandConstant('{commonpf64}\Git\cmd\git.exe')) or
            FileExists(ExpandConstant('{commonpf32}\Git\cmd\git.exe')) or FileExists(ExpandConstant('{localappdata}\Programs\Git\cmd\git.exe'));
end;

procedure EnsureGit;
var
  rc: Integer;
begin
  if not WizardSilent then
    WizardForm.StatusLabel.Caption := 'Checking for Git...';
  if GitFound then
  begin
    Log('Git found, left as it is.');
    Exit;
  end;
  Log('No Git found: installing ' + GIT_PKG);
  if not WizardSilent then
    WizardForm.StatusLabel.Caption := 'Installing Git (needed by Gitleaks, this can take a few minutes)...';
  rc := WingetRun(GIT_INSTALL);
  if rc = 0 then
    Remember('winget|' + GIT_PKG + '|Git');
  if GitFound or (rc = -2) then
    Exit;
  Failed := Failed + '- Git (needed by Gitleaks): code ' + IntToStr(rc) + #13#10 + '  Install it by hand: ' + GIT_INSTALL + #13#10;
  Log('FAILED Git code ' + IntToStr(rc));
end;

// Java is a prerequisite (ZAP cannot run without it): always checked, installed only when missing or too old.
// When ZAP is ticked, its winget package brings Temurin 17 as a dependency (VM run 3: two Javas, one extra UAC prompt),
// so the first call only defers; InstallTools calls again after the tools, and installs Java 21 only if still none.
procedure EnsureJava(MayDefer: Boolean);
var
  rc: Integer;
begin
  if not WizardSilent then
    WizardForm.StatusLabel.Caption := 'Checking for Java 17 or newer...';
  if JavaFound then
  begin
    Log('Java 17 or newer found, left as it is.');
    JavaDeferred := False;
    Exit;
  end;
  if MayDefer and WizardIsComponentSelected('grp_dast\tool_zap') then
  begin
    Log('No Java 17 or newer yet: ZAP is ticked and brings Temurin 17, so Java is checked again after the tools.');
    JavaDeferred := True;
    Exit;
  end;
  JavaDeferred := False;
  Log('No Java 17 or newer found: installing ' + JAVA_PKG);
  if not WizardSilent then
    WizardForm.StatusLabel.Caption := 'Installing Java 21 (needed by ZAP, this can take a few minutes)...';
  rc := WingetRun(JAVA_INSTALL);
  if rc = 0 then
    Remember('winget|' + JAVA_PKG + '|' + JAVA_TITLE);
  if JavaFound or (rc = -2) then   // second check: also proves the app finds the new JDK although this process has the old PATH
    Exit;
  if rc = 0 then
    Failed := Failed + '- Java 21: installed, but Security Agent cannot find it. Restart the computer, then open the Tools screen.' + #13#10
  else
    Failed := Failed + '- Java 21 (needed by ZAP): code ' + IntToStr(rc) + #13#10 + '  Install it by hand: ' + JAVA_INSTALL + #13#10;
  Log('FAILED Java code ' + IntToStr(rc));
end;

// Registry tag "3.13", "3.13-32" or "3.13t": True for 3.<PY_MIN_MINOR> up to 3.<PY_MAX_MINOR> (the one we install), not a
// free-threaded "t" build. The pip tools need wheels, which lag behind the newest Python (checkov failed on 3.15).
function PyTagOk(const Tag: String): Boolean;
var
  p, i, minor: Integer;
  Digits: String;
begin
  Result := False;
  p := Pos('.', Tag);
  if (p = 0) or (Copy(Tag, 1, p - 1) <> '3') then
    Exit;
  Digits := '';
  i := p + 1;
  while (i <= Length(Tag)) and (Tag[i] >= '0') and (Tag[i] <= '9') do
  begin
    Digits := Digits + Tag[i];
    i := i + 1;
  end;
  minor := StrToIntDef(Digits, 0);
  Result := (minor >= PY_MIN_MINOR) and (minor <= PY_MAX_MINOR) and not ((i <= Length(Tag)) and (Tag[i] = 't'));
end;

// Ask the interpreter itself: a registry entry can point at a deleted or broken install.
function PyRuns(const Exe: String): Boolean;
begin
  Result := FileExists(Exe) and
    (ExecRc(Exe, '-c "import sys; sys.exit(not (3, ' + IntToStr(PY_MIN_MINOR) + ') <= sys.version_info[:2] <= (3, ' +
                 IntToStr(PY_MAX_MINOR) + '))"') = 0);
end;

function PyFromRoot(Root: Integer; var Exe: String): Boolean;
var
  Tags: TArrayOfString;
  i: Integer;
  Key, Path: String;
begin
  Result := False;
  if not RegGetSubkeyNames(Root, 'Software\Python\PythonCore', Tags) then
    Exit;
  for i := GetArrayLength(Tags) - 1 downto 0 do   // names come sorted, so the newest version is tried first
  begin
    if not PyTagOk(Tags[i]) then
      Continue;
    Key := 'Software\Python\PythonCore\' + Tags[i] + '\InstallPath';
    if not RegQueryStringValue(Root, Key, 'ExecutablePath', Path) then
      if RegQueryStringValue(Root, Key, '', Path) then
        Path := AddBackslash(Path) + 'python.exe';
    if PyRuns(Path) then
    begin
      Exe := Path;
      Result := True;
      Exit;
    end;
  end;
end;

// Python 3.10 to 3.13 from the registry (PEP 514), never from PATH: the Windows Store "python" stub is on PATH but
// never registered, and the registry is updated the moment winget finishes while this process keeps its old PATH.
function FindPython(var Exe: String): Boolean;
begin
  Result := PyFromRoot(HKEY_CURRENT_USER, Exe);
  if not Result and IsWin64 then
    Result := PyFromRoot(HKEY_LOCAL_MACHINE_64, Exe);
  if not Result then
    Result := PyFromRoot(HKEY_LOCAL_MACHINE_32, Exe);
end;

// Python is a prerequisite (the pip tools run on it): always checked, installed only when missing or too old.
procedure EnsurePython(var Exe: String);
var
  rc: Integer;
  Before: Boolean;
begin
  if not WizardSilent then
    WizardForm.StatusLabel.Caption := 'Checking for Python 3.' + IntToStr(PY_MIN_MINOR) + ' to 3.' + IntToStr(PY_MAX_MINOR) + '...';
  if FindPython(Exe) then
  begin
    Log('Python found, left as it is: ' + Exe);
    Exit;
  end;
  Log('No Python 3.' + IntToStr(PY_MIN_MINOR) + ' to 3.' + IntToStr(PY_MAX_MINOR) + ' found: installing ' + PY_PKG);
  if not WizardSilent then
    WizardForm.StatusLabel.Caption := 'Installing Python (needed by Semgrep and pip-audit, this can take a few minutes)...';
  Before := CompanionPresent(PYLAUNCHER_PKG);
  rc := WingetRun(PY_INSTALL);
  if rc = 0 then
  begin
    Remember('winget|' + PY_PKG + '|Python');
    RememberCompanion(PY_PKG, Before);
  end;
  if FindPython(Exe) then
    Exit;
  Exe := '';
  if rc = -2 then
    Exit;   // winget is missing: reported once by EnsureWinget
  if rc = 0 then
    Failed := Failed + '- Python: installed, but Security Agent cannot find it. Restart the computer, then open the Tools screen.' + #13#10
  else
    Failed := Failed + '- Python (needed by the pip tools): code ' + IntToStr(rc) + #13#10 + '  Install it by hand: ' + PY_INSTALL + #13#10;
  Log('FAILED Python code ' + IntToStr(rc));
end;

// Last step: download the Trivy and Grype databases (a few hundred MB) so the first scan starts current and works offline.
// Never a failure of the install: offline, the tools fetch their database on the first online scan, as before.
// Nothing happens when neither tool is installed (the app skips tools it does not find).
procedure RefreshDatabases;
var
  rc: Integer;
begin
  if not WizardSilent then
    WizardForm.StatusLabel.Caption := 'Downloading the Trivy and Grype vulnerability databases (this can take a few minutes)...';
  rc := ExecRc(ExpandConstant('{app}\SecurityAgent.exe'), '--refresh-databases');
  if rc = 0 then
    Log('Vulnerability databases are up to date.')
  else
    Log('Vulnerability database download did not finish (code ' + IntToStr(rc) + '): the first online scan downloads it.');
end;

// Each pip tool gets its own venv in {app}\pytools\<id> (plan 10.7): its dependencies cannot clash with another tool's
// or the user's packages, and uninstalling deletes the folder with all of them. A half-made venv is removed.
function InstallPipTool(const Py, Pkg: String): Integer;
var
  Venv: String;
begin
  Venv := ExpandConstant('{app}\pytools\') + Pkg;
  Result := ExecRc(Py, '-m venv --clear "' + Venv + '"');   // --clear: a venv whose Python was uninstalled is made anew
  if Result = 0 then
    Result := ExecRc(Venv + '\Scripts\python.exe', '-m pip install --disable-pip-version-check ' + Pkg);
  if Result <> 0 then
    DelTree(Venv, True, True, True);
end;

procedure InstallTools;
var
  i, rc: Integer;
  Hint, Py: String;
  Present, Before: Boolean;
begin
  EnsureWinget;
  EnsureWebView2;
  EnsureJava(True);
  EnsurePython(Py);
  EnsureGit;
  RegisterTools;
  for i := 0 to GetArrayLength(Tools) - 1 do
  begin
    if not WizardIsComponentSelected(Tools[i].Comp) then
      Continue;
    if (Tools[i].Kind = 'pip') and (Py = '') then
    begin
      Failed := Failed + '- ' + Tools[i].Title + ': needs Python, which is missing (see above).' + #13#10;
      Continue;
    end;
    if not WizardSilent then
      WizardForm.StatusLabel.Caption := 'Checking ' + Tools[i].Title + '...';
    if Tools[i].Kind = 'pip' then   // the app's own lookup: any copy it can run counts, not only one Python's packages
      Present := AppCheck('--check-tool ' + Tools[i].Pkg)
    else
      Present := RunCmd(Tools[i].Check) = 0;
    if Present then
    begin
      Log(Tools[i].Title + ' is already installed, left as it is.');
      Continue;
    end;
    if not WizardSilent then
      WizardForm.StatusLabel.Caption := 'Installing ' + Tools[i].Title + ' (this can take a few minutes)...';
    Before := CompanionPresent(CompanionOf(Tools[i].Pkg));
    if Tools[i].Kind = 'pip' then
      rc := InstallPipTool(Py, Tools[i].Pkg)
    else
      rc := WingetRun(Tools[i].Install);
    if rc = 0 then
    begin
      if Tools[i].Kind <> 'pip' then   // a pip tool lives in {app}\pytools, which the uninstaller deletes as a whole
      begin
        Remember(Tools[i].Kind + '|' + Tools[i].Pkg + '|' + Tools[i].Title);
        RememberCompanion(Tools[i].Pkg, Before);
      end;
    end
    else if rc = -2 then
      Log('SKIPPED ' + Tools[i].Title + ': winget is missing')
    else
    begin
      Hint := '';
      if rc = 9009 then
        Hint := ' (winget or Python was not found)';
      Failed := Failed + '- ' + Tools[i].Title + ': code ' + IntToStr(rc) + Hint + #13#10 +
                '  Install it by hand: ' + Tools[i].Install + #13#10;
      Log('FAILED ' + Tools[i].Title + ' code ' + IntToStr(rc));
    end;
  end;
  if JavaDeferred then
    EnsureJava(False);   // ZAP failed, was already there, or its Java is not found: install Java 21 as before
  RefreshDatabases;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    InstallTools;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID = wpFinished) and (Failed <> '') then
    MsgBox('Security Agent is installed, but these tools could not be installed:' + #13#10#13#10 + Failed,
           mbInformation, MB_OK);
end;

// ---- Uninstall (plan 8.4) ------------------------------------------------------------------------------------
// The choice is made on one checklist page (plan 10.12, InitializeUninstall). Silent uninstall keeps everything unless
// asked: /REMOVETOOLS=1, /REMOVEPREREQS=1 (Java, Python, Git, Node.js; only when no scanner stays) and /REMOVEDATA=1.

// installed-tools.txt sits in a user-writable folder and its fields end up on a command line: accept only
// plain package ids.
function IsSafeId(const S: String): Boolean;
var
  i: Integer;
  C: Char;
begin
  Result := (Length(S) > 0) and (Length(S) < 100);
  for i := 1 to Length(S) do
  begin
    C := S[i];
    if not (((C >= 'a') and (C <= 'z')) or ((C >= 'A') and (C <= 'Z')) or ((C >= '0') and (C <= '9')) or
            (C = '.') or (C = '-') or (C = '_')) then
      Result := False;
  end;
end;

function NextField(var S: String): String;
var
  p: Integer;
begin
  p := Pos('|', S);
  if p = 0 then
  begin
    Result := S;
    S := '';
  end
  else
  begin
    Result := Copy(S, 1, p - 1);
    S := Copy(S, p + 1, Length(S));
  end;
end;

// Stops the app and the ZAP it started: a running exe or a Java holding ZAP's folder would block the removal.
// Only the java.exe whose command line points at the app's own ZAP folder is stopped, never another Java.
procedure StopAppProcesses;
var
  Script: String;
  rc: Integer;
begin
  Exec(ExpandConstant('{cmd}'), '/C taskkill /IM SecurityAgent.exe /T /F >nul 2>&1', '', SW_HIDE, ewWaitUntilTerminated, rc);
  Script := ExpandConstant('{tmp}\sa-stop-zap.ps1');
  SaveStringToFile(Script,
    'Get-CimInstance Win32_Process | Where-Object { $_.Name -eq "java.exe" -and $_.CommandLine -like "*\.security-agent\zap*" } | ' +
    'ForEach-Object { Stop-Process -Id $_.ProcessId -Force }', False);
  Exec('powershell.exe', '-NoProfile -ExecutionPolicy Bypass -File "' + Script + '"', '', SW_HIDE, ewWaitUntilTerminated, rc);
end;

// Prerequisites other programs may use too: removed only after their own question, default No.
function IsPrereq(const Kind, Pkg: String): Boolean;
begin
  Result := ((Kind = 'winget') and ((Pkg = JAVA_PKG) or (Pkg = PY_PKG) or (Pkg = GIT_PKG) or (Pkg = NODE_PKG) or
                                    (Pkg = TEMURIN_PKG) or (Pkg = PYLAUNCHER_PKG))) or
            ((Kind = 'exe') and (Pkg = NPCAP_PKG));
end;

// Removed by the app's elevated helper (backend/removal.py) after one permission prompt: winget's quiet MSI uninstall
// cannot ask for admin rights itself, and Nmap, Npcap and ZAP need their own uninstaller with its quiet switch.
function NeedsAdmin(const Kind, Pkg: String): Boolean;
begin
  Result := ((Kind = 'winget') and ((Pkg = JAVA_PKG) or (Pkg = GIT_PKG) or (Pkg = NODE_PKG) or (Pkg = TEMURIN_PKG) or
                                    (Pkg = PYLAUNCHER_PKG) or (Pkg = NMAP_PKG) or (Pkg = ZAP_PKG))) or
            ((Kind = 'exe') and (Pkg = NPCAP_PKG));
end;

// The manifest is a user-writable file, written by this installer and by the app: only packages this installer knows
// are accepted, and the name shown comes from here, never from the file.
function KnownTitle(const Kind, Pkg: String; var Title: String): Boolean;
var
  i: Integer;
begin
  Result := IsSafeId(Pkg);
  if not Result then
    Exit;
  if (Kind = 'winget') and (Pkg = JAVA_PKG) then Title := JAVA_TITLE
  else if (Kind = 'winget') and (Pkg = PY_PKG) then Title := 'Python'
  else if (Kind = 'winget') and (Pkg = GIT_PKG) then Title := 'Git'
  else if (Kind = 'winget') and (Pkg = NODE_PKG) then Title := 'Node.js (npm audit)'
  else if (Kind = 'winget') and (Pkg = TEMURIN_PKG) then Title := 'Java 17 (Temurin, came with ZAP)'
  else if (Kind = 'winget') and (Pkg = PYLAUNCHER_PKG) then Title := 'Python Launcher'
  else if (Kind = 'exe') and (Pkg = NPCAP_PKG) then Title := 'Npcap (came with Nmap)'
  else
  begin
    Result := False;
    for i := 0 to GetArrayLength(Tools) - 1 do
      if (Tools[i].Kind = Kind) and (Tools[i].Pkg = Pkg) then
      begin
        Title := Tools[i].Title;
        Result := True;
        Exit;
      end;
  end;
end;

// Databases and caches the tools write in the user's profile: deleted only together with a tool we remove.
procedure RemoveToolCache(const Title: String);
var
  Home, Local: String;
begin
  Home := ExpandConstant('{%USERPROFILE}');
  Local := ExpandConstant('{localappdata}');
  if (Home = '') or (Local = '') then
    Exit;
  if Title = 'Trivy' then
    DelTree(Local + '\trivy', True, True, True)
  else if Title = 'Grype' then
  begin
    DelTree(Local + '\cache\grype', True, True, True);
    RemoveDir(Local + '\cache');      // only when empty: other programs cache there too
  end
  else if Title = 'OWASP ZAP' then
  begin
    // both appeared on a clean VM with only ZAP and Security Agent installed; they are caches and are made again on demand
    DelTree(Local + '\org.graalvm.polyglot', True, True, True);
    DelTree(Home + '\.cache\selenium', True, True, True);
    RemoveDir(Home + '\.cache');
  end
  else if Title = 'ffuf' then
    DelTree(Local + '\ffuf', True, True, True)
  else if Title = 'Checkov' then
    DelTree(Local + '\checkov', True, True, True)
  else if Title = 'Semgrep' then
  begin
    DelTree(Home + '\.semgrep', True, True, True);
    DeleteFile(Home + '\.cache\semgrep_version');
  end;
end;

// A winget portable package (Trivy, Gitleaks, ...) leaves its empty folder in WinGet\Packages. RemoveDir deletes a
// folder only when it is empty; Pkg passed IsSafeId, so it holds no wildcard or path.
procedure RemoveEmptyWingetFolders(const Pkg: String);
var
  F: TFindRec;
  Base: String;
begin
  Base := ExpandConstant('{localappdata}') + '\Microsoft\WinGet\Packages\';
  if FindFirst(Base + Pkg + '_*', F) then
  try
    repeat
      if (F.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0 then
        if RemoveDir(Base + F.Name) then
          Log('Removed empty folder ' + Base + F.Name);
    until not FindNext(F);
  finally
    FindClose(F);
  end;
end;

// The Python uninstaller leaves empty %LOCALAPPDATA%\Programs\Python\Python3xx folders. RemoveDir deletes only empty ones.
procedure RemoveEmptyPythonFolders;
var
  F: TFindRec;
  Base: String;
begin
  Base := ExpandConstant('{localappdata}') + '\Programs\Python\';
  if FindFirst(Base + 'Python3*', F) then
  try
    repeat
      if (F.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0 then
        RemoveDir(Base + F.Name);
    until not FindNext(F);
  finally
    FindClose(F);
  end;
  RemoveDir(Base);
end;

// Config folders the ProjectDiscovery tools write when they run; removed only when the app downloaded the tool itself.
procedure RemoveDownloadedToolConfig;
var
  Roam: String;
begin
  Roam := ExpandConstant('{userappdata}');
  if DirExists(ExpandConstant('{app}\bin\nuclei')) then
  begin
    DelTree(Roam + '\nuclei', True, True, True);
    DelTree(Roam + '\uncover', True, True, True);      // nuclei's own dependency tool
  end;
  if DirExists(ExpandConstant('{app}\bin\httpx')) then
    DelTree(Roam + '\httpx', True, True, True);
end;

var
  UninstallFailed: String;   // names of what could not be removed, shown once at the end
  AdminIds, AdminList: String;   // ids for the elevated helper: space-separated for its command line, '|'-separated to walk

// winget exit code for "no installed package found": already gone counts as done
procedure UninstallOne(const Kind, Pkg, Title: String);
var
  rc, N: Integer;
  Py: String;
begin
  rc := -1;
  // Retry: two Windows Installer packages in a row can collide (error 1618) and the first try then does nothing.
  for N := 1 to 3 do
  begin
    if Kind = 'winget' then
    begin
      if not Exec(ExpandConstant('{cmd}'), '/C winget uninstall --id ' + Pkg + ' --exact --silent', '', SW_HIDE, ewWaitUntilTerminated, rc) then
        rc := -1;
    end
    else if (Kind = 'pip') and FindPython(Py) then
      rc := ExecRc(Py, '-m pip uninstall -y ' + Pkg)
    else
      rc := -1;
    Log('Uninstall ' + Title + ' (try ' + IntToStr(N) + '): code ' + IntToStr(rc));
    if (rc = 0) or (rc = -1978335212) then
      Break;
    Sleep(5000);
  end;
  if (rc = 0) or (rc = -1978335212) then
  begin
    RemoveToolCache(Title);
    if Kind = 'winget' then
      RemoveEmptyWingetFolders(Pkg);
  end
  else
    UninstallFailed := UninstallFailed + '- ' + Title + ' (code ' + IntToStr(rc) + ')' + #13#10;
end;

procedure AddAdmin(const Pkg: String);
begin
  if Pos('|' + Pkg + '|', '|' + AdminList) = 0 then
  begin
    AdminList := AdminList + Pkg + '|';
    AdminIds := AdminIds + ' ' + Pkg;
  end;
end;

// One Windows permission prompt, then the app's helper removes every package in AdminIds quietly and writes
// "<id>|<code>" lines. A declined prompt (error 1223) leaves them all installed, and they are listed at the end.
procedure RemoveAsAdmin;
var
  ResultFile, Rest, Id, Code, Title: String;
  Lines: TArrayOfString;
  i, Err: Integer;
begin
  if AdminIds = '' then
    Exit;
  ResultFile := ExpandConstant('{tmp}\sa-removed.txt');
  DeleteFile(ResultFile);
  Log('Removing as administrator:' + AdminIds);
  if not ShellExec('runas', ExpandConstant('{app}\SecurityAgent.exe'), '--remove-packages "' + ResultFile + '"' + AdminIds,
                   '', SW_HIDE, ewWaitUntilTerminated, Err) then
    Log('The elevated removal did not start: code ' + IntToStr(Err));
  if not LoadStringsFromFile(ResultFile, Lines) then
    SetArrayLength(Lines, 0);
  Rest := AdminList;
  while Rest <> '' do
  begin
    Id := NextField(Rest);
    if Id = '' then
      Continue;
    Code := 'not run: the permission prompt was declined or the helper failed';
    for i := 0 to GetArrayLength(Lines) - 1 do
      if Pos(Id + '|', Lines[i]) = 1 then
        Code := Copy(Lines[i], Length(Id) + 2, 20);
    Log('Uninstall ' + Id + ' (as administrator): ' + Code);
    if Id = NPCAP_PKG then
      KnownTitle('exe', Id, Title)
    else
      KnownTitle('winget', Id, Title);
    if Code = '0' then
      RemoveToolCache(Title)
    else
      UninstallFailed := UninstallFailed + '- ' + Title + ' (' + Code + ')' + #13#10;
  end;
end;

// ---- What to remove (plan 10.12): one checklist page at the start of the uninstall --------------------------------
// UItems holds each known manifest entry once (Comp = 'tool' or 'pre'); URemove is the choice for it.
var
  UItems: array of TTool;
  URemove: array of Boolean;
  UBoxIdx: array of Integer;   // the item's row in UList
  URemoveData: Boolean;
  UList: TNewCheckListBox;
  UWarn: TNewStaticText;
  UDataIdx: Integer;

function DataDir: String;
begin
  Result := '';
  if ExpandConstant('{%USERPROFILE}') <> '' then
    Result := ExpandConstant('{%USERPROFILE}') + '\.security-agent';
end;

procedure CollectUninstallItems;
var
  Lines: TArrayOfString;
  i, j, n: Integer;
  Row, Kind, Pkg, Title: String;
  Seen: Boolean;
begin
  SetArrayLength(UItems, 0);
  if GetArrayLength(Tools) = 0 then
    RegisterTools;
  if LoadStringsFromFile(ExpandConstant('{app}\installed-tools.txt'), Lines) then
    for i := 0 to GetArrayLength(Lines) - 1 do
    begin
      Row := Lines[i];
      Kind := NextField(Row);
      Pkg := NextField(Row);
      if not KnownTitle(Kind, Pkg, Title) then
      begin
        Log('installed-tools.txt: ignored an unknown entry: ' + Lines[i]);
        Continue;
      end;
      Seen := False;
      for j := 0 to GetArrayLength(UItems) - 1 do
        if (UItems[j].Kind = Kind) and (UItems[j].Pkg = Pkg) then
          Seen := True;
      if Seen then
        Continue;
      n := GetArrayLength(UItems);
      SetArrayLength(UItems, n + 1);
      UItems[n].Kind := Kind;
      UItems[n].Pkg := Pkg;
      UItems[n].Title := Title;    // from KnownTitle, never from the file
      if IsPrereq(Kind, Pkg) then
        UItems[n].Comp := 'pre'
      else
        UItems[n].Comp := 'tool';
    end;
  SetArrayLength(URemove, GetArrayLength(UItems));
  SetArrayLength(UBoxIdx, GetArrayLength(UItems));
end;

function HasScanners: Boolean;
var
  i: Integer;
begin
  Result := False;
  for i := 0 to GetArrayLength(UItems) - 1 do
    if UItems[i].Comp = 'tool' then
      Result := True;
end;

// Silent uninstall keeps the old rules: everything defaults to kept, and prerequisites go only when no scanner stays.
procedure SilentChoices;
var
  i: Integer;
  RemoveTools, RemovePre: Boolean;
begin
  RemoveTools := ExpandConstant('{param:REMOVETOOLS|0}') = '1';
  RemovePre := (ExpandConstant('{param:REMOVEPREREQS|0}') = '1') and (RemoveTools or not HasScanners);
  for i := 0 to GetArrayLength(UItems) - 1 do
    if UItems[i].Comp = 'tool' then
      URemove[i] := RemoveTools
    else
      URemove[i] := RemovePre;
  URemoveData := ExpandConstant('{param:REMOVEDATA|0}') = '1';
end;

function Chosen(const Kind, Pkg: String): Boolean;
var
  i: Integer;
begin
  Result := False;
  for i := 0 to GetArrayLength(UItems) - 1 do
    if (UItems[i].Kind = Kind) and (UItems[i].Pkg = Pkg) then
      Result := URemove[i];
end;

// A scanner that stays still needs these programs to run.
function Needs(const Kind, Pkg, PrePkg: String): Boolean;
begin
  Result := ((Kind = 'pip') and (PrePkg = PY_PKG)) or
            ((Pkg = ZAP_PKG) and ((PrePkg = JAVA_PKG) or (PrePkg = TEMURIN_PKG))) or
            ((Pkg = NMAP_PKG) and (PrePkg = NPCAP_PKG)) or
            ((Pkg = 'Gitleaks.Gitleaks') and (PrePkg = GIT_PKG));
end;

procedure UpdateWarning(Sender: TObject);
var
  i, j: Integer;
  Text: String;
begin
  Text := '';
  for i := 0 to GetArrayLength(UItems) - 1 do
    if (UItems[i].Comp = 'tool') and not UList.Checked[UBoxIdx[i]] then
      for j := 0 to GetArrayLength(UItems) - 1 do
        if (UItems[j].Comp = 'pre') and UList.Checked[UBoxIdx[j]] and Needs(UItems[i].Kind, UItems[i].Pkg, UItems[j].Pkg) then
          Text := Text + UItems[i].Title + ' stays but needs ' + UItems[j].Title + ', which is ticked for removal.' + #13#10;
  if Text <> '' then
    Text := 'Warning: ' + Text;
  UWarn.Caption := Text;
end;

// False when the user cancels: the uninstall then stops before anything is removed.
function ShowUninstallChoices: Boolean;
var
  Form: TSetupForm;
  Intro: TNewStaticText;
  OkBtn, CancelBtn: TNewButton;
  i: Integer;
  Group: Boolean;
begin
  Form := CreateCustomForm(ScaleX(460), ScaleY(400), False, False);
  try
    Form.Caption := 'Uninstall Security Agent';

    Intro := TNewStaticText.Create(Form);
    Intro.Parent := Form;
    Intro.Left := ScaleX(12);
    Intro.Top := ScaleY(12);
    Intro.Width := Form.ClientWidth - ScaleX(24);
    Intro.WordWrap := True;
    Intro.Caption := 'The app is always removed. Choose what else goes with it. ' +
                     'Scanners that were on this computer before Security Agent are not listed and stay.';

    UList := TNewCheckListBox.Create(Form);
    UList.Parent := Form;
    UList.Left := ScaleX(12);
    UList.Top := ScaleY(52);
    UList.Width := Form.ClientWidth - ScaleX(24);
    UList.Height := ScaleY(200);   // leaves about six lines for the warning above the buttons

    Group := False;
    for i := 0 to GetArrayLength(UItems) - 1 do
      if UItems[i].Comp = 'tool' then
      begin
        if not Group then
          UList.AddGroup('Scanners Security Agent installed', '', 0, nil);
        Group := True;
        UBoxIdx[i] := UList.AddCheckBox(UItems[i].Title, '', 1, True, True, False, True, nil);
      end;
    Group := False;
    for i := 0 to GetArrayLength(UItems) - 1 do
      if UItems[i].Comp = 'pre' then
      begin
        if not Group then
          UList.AddGroup('Programs other software may use (leave unticked if unsure)', '', 0, nil);
        Group := True;
        UBoxIdx[i] := UList.AddCheckBox(UItems[i].Title, '', 1, False, True, False, True, nil);
      end;
    UDataIdx := -1;
    if (DataDir <> '') and DirExists(DataDir) then
    begin
      UList.AddGroup('Your data', '', 0, nil);
      UDataIdx := UList.AddCheckBox('Scan history, reports and settings (cannot be undone)', DataDir, 1, False, True, False, True, nil);
    end;

    UWarn := TNewStaticText.Create(Form);
    UWarn.Parent := Form;
    UWarn.Left := ScaleX(12);
    UWarn.Top := UList.Top + UList.Height + ScaleY(8);
    UWarn.Width := Form.ClientWidth - ScaleX(24);
    UWarn.WordWrap := True;
    UWarn.Font.Style := [fsBold];

    OkBtn := TNewButton.Create(Form);
    OkBtn.Parent := Form;
    OkBtn.Caption := 'Uninstall';
    OkBtn.Width := ScaleX(90);
    OkBtn.Height := ScaleY(25);
    OkBtn.Left := Form.ClientWidth - ScaleX(12 + 90 + 8 + 90);
    OkBtn.Top := Form.ClientHeight - ScaleY(12 + 25);
    OkBtn.ModalResult := mrOk;
    OkBtn.Default := True;

    CancelBtn := TNewButton.Create(Form);
    CancelBtn.Parent := Form;
    CancelBtn.Caption := 'Cancel';
    CancelBtn.Width := ScaleX(90);
    CancelBtn.Height := ScaleY(25);
    CancelBtn.Left := Form.ClientWidth - ScaleX(12 + 90);
    CancelBtn.Top := OkBtn.Top;
    CancelBtn.ModalResult := mrCancel;
    CancelBtn.Cancel := True;

    UList.OnClickCheck := @UpdateWarning;
    UpdateWarning(nil);

    Result := Form.ShowModal = mrOk;
    if Result then
    begin
      for i := 0 to GetArrayLength(UItems) - 1 do
        URemove[i] := UList.Checked[UBoxIdx[i]];
      URemoveData := (UDataIdx >= 0) and UList.Checked[UDataIdx];
    end;
  finally
    Form.Free;
  end;
end;

function InitializeUninstall(): Boolean;
begin
  Result := True;
  URemoveData := False;
  CollectUninstallItems;
  if UninstallSilent then
    SilentChoices
  else if (GetArrayLength(UItems) > 0) or ((DataDir <> '') and DirExists(DataDir)) then
    Result := ShowUninstallChoices;
end;

procedure RemoveInstalledTools;
var
  Lines: TArrayOfString;
  i: Integer;
  Row, Kind, Pkg, Title, PyTitle: String;
begin
  if not LoadStringsFromFile(ExpandConstant('{app}\installed-tools.txt'), Lines) then
    Exit;
  if GetArrayLength(Tools) = 0 then
    RegisterTools;
  // scanners first (the pip ones need Python), then the prerequisites with Python last
  PyTitle := '';
  for i := GetArrayLength(Lines) - 1 downto 0 do
  begin
    Row := Lines[i];
    Kind := NextField(Row);
    Pkg := NextField(Row);
    if KnownTitle(Kind, Pkg, Title) and Chosen(Kind, Pkg) and not IsPrereq(Kind, Pkg) then
      if NeedsAdmin(Kind, Pkg) then
        AddAdmin(Pkg)
      else
        UninstallOne(Kind, Pkg, Title);
  end;
  for i := GetArrayLength(Lines) - 1 downto 0 do
  begin
    Row := Lines[i];
    Kind := NextField(Row);
    Pkg := NextField(Row);
    if not (KnownTitle(Kind, Pkg, Title) and Chosen(Kind, Pkg) and IsPrereq(Kind, Pkg)) then
      Continue;
    if Pkg = PY_PKG then
      PyTitle := Title
    else if NeedsAdmin(Kind, Pkg) then
      AddAdmin(Pkg)
    else
      UninstallOne(Kind, Pkg, Title);
  end;
  RemoveAsAdmin;    // scanners were added first, so Nmap goes before Npcap and ZAP before its Temurin
  if PyTitle <> '' then
  begin
    UninstallOne('winget', PY_PKG, PyTitle);
    RemoveEmptyPythonFolders;
  end;

  if (UninstallFailed <> '') and not UninstallSilent then
    MsgBox('These could not be removed. Remove them in Settings, Apps:' + #13#10#13#10 + UninstallFailed, mbInformation, MB_OK);
end;

// API keys for AI help sit in the user's Windows Credential Manager (plan 7.2a), not in the data folder. A secret is not
// history, so they always go (plan 10.14); the app removes only its own SecurityAgent/ai/* entries.
procedure RemoveAiKeys;
begin
  if FileExists(ExpandConstant('{app}\SecurityAgent.exe')) then
    Log('AI keys removed, exit code ' + IntToStr(ExecRc(ExpandConstant('{app}\SecurityAgent.exe'), '--remove-ai-keys')));
end;

// The scan history, reports and ZAP's folder live in the user's profile, not in the app folder: kept unless asked.
procedure RemoveUserData;
begin
  if URemoveData and (DataDir <> '') and DirExists(DataDir) then
    DelTree(DataDir, True, True, True);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    StopAppProcesses;
    if DirExists(ExpandConstant('{app}\pytools\semgrep')) then   // the venv goes with [UninstallDelete]; its cache goes here
      RemoveToolCache('Semgrep');
    if DirExists(ExpandConstant('{app}\pytools\checkov')) then
      RemoveToolCache('Checkov');
    RemoveDownloadedToolConfig;
    RemoveInstalledTools;
    RemoveAiKeys;
    RemoveUserData;
  end;
end;
