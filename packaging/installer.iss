; ScanSeal installer (plan 8.3). Build with packaging\build.bat, or by hand:
;   python packaging\gen_installer_components.py
;   ISCC packaging\installer.iss
; Output: dist\ScanSeal-Setup.exe
; Per-user install (no admin needed for the app itself). The optional scanners come from winget / pip, chosen on the
; Components page; some of them need administrator rights (Nmap, ZAP, Java), asked for once (see below).
; Java 17 or newer is a prerequisite: always checked after the app is copied, installed (Java 21) only when missing.
; Python 3.10 to 3.13 too (found in the registry, installed only when missing); each pip tool gets its own
; venv made from it, in {app}\pytools\<tool>, removed with the app.
; Also checked, and installed when missing: winget itself (registered, never downloaded), the WebView2 runtime, Git (Gitleaks).
; One Windows permission prompt, at the start, for the machine-wide installs (WebView2, Java, Git, Node.js, Nmap, ZAP):
; they run together in one elevated cmd (elevate_code.pas). A second one only when ZAP's Java did not come and Java 21
; is still needed. Uninstalling those tools still asks once per package.
; Silent install: ScanSeal-Setup.exe /VERYSILENT /COMPONENTS="app,grp_dependency,grp_dependency\tool_trivy" (a tool needs its group listed too)

#ifndef AppVersion
  #define AppVersion "0.3.9"
#endif

[Setup]
AppId={{B7C2E4A1-5D3F-4E8A-9C61-2F0A7D9B3E45}
AppName=ScanSeal
AppVersion={#AppVersion}
AppPublisher=ScanSeal
DefaultDirName={autopf}\ScanSeal
DefaultGroupName=ScanSeal
PrivilegesRequired=lowest
; timestamped log in %TEMP%\Setup Log ... .txt: shows where the install minutes go (plan 10.15)
SetupLogging=yes
OutputDir=..\dist
OutputBaseFilename=ScanSeal-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=icon.ico
; branded side panel and header image, three sizes each for 100%, 150% and 200% screen scaling (make_wizard_images.py)
WizardImageFile=wizard_side_164.bmp,wizard_side_246.bmp,wizard_side_328.bmp
WizardSmallImageFile=wizard_small_55.bmp,wizard_small_83.bmp,wizard_small_110.bmp
WizardImageStretch=no
UninstallDisplayIcon={app}\ScanSeal.exe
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
Source: "..\dist\ScanSeal\*"; DestDir: "{app}"; Components: app; Flags: recursesubdirs createallsubdirs ignoreversion; Excludes: "bin\*,pytools\*"
; bin and pytools hold tools installed on the build PC (plan 10.7, 10.10): users install their own from the app
Source: "..\LICENSE"; DestDir: "{app}"; Components: app; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Components: app; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\ScanSeal"; Filename: "{app}\ScanSeal.exe"; AppUserModelID: "ScanSeal.App"
Name: "{autodesktop}\ScanSeal"; Filename: "{app}\ScanSeal.exe"; Tasks: desktopicon; AppUserModelID: "ScanSeal.App"

[Registry]
; scanseal:scans/<id>: a click on the scan-finished notification opens that scan (backend/desktop.py link_target)
Root: HKCU; Subkey: "Software\Classes\scanseal"; ValueType: string; ValueData: "URL:ScanSeal"; Components: app; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\scanseal"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""; Components: app
Root: HKCU; Subkey: "Software\Classes\scanseal\DefaultIcon"; ValueType: string; ValueData: """{app}\ScanSeal.exe"",0"; Components: app
Root: HKCU; Subkey: "Software\Classes\scanseal\shell\open\command"; ValueType: string; ValueData: """{app}\ScanSeal.exe"" ""%1"""; Components: app

[Run]
Filename: "{app}\ScanSeal.exe"; Description: "Start ScanSeal"; Flags: nowait postinstall skipifsilent

[Messages]
WelcomeLabel1=Welcome to ScanSeal
WelcomeLabel2=This installs ScanSeal on your computer.%n%nIt scans your own web apps, source code and servers for security problems. Everything runs on this computer: nothing is uploaded.%n%nOn the next pages you choose which scanners to add. Close other programs before you continue.
FinishedHeadingLabel=ScanSeal is ready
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

#include "elevate_code.pas"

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
begin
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
    Result := RunCmd('winget list --id ' + Pkg + ' --exact --accept-source-agreements --disable-interactivity >nul 2>&1') = 0;   // without the first flag a clean PC waits for a Y/N nobody can see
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
// Everything below installs through winget, so winget is checked once, first. Order in InstallTools: winget, the one
// elevated run (PrepareAdmin), WebView2, Java, Python, Git, then the scanners.
var
  WingetOk: Boolean;
  JavaDeferred: Boolean;   // no Java yet, ZAP ticked: its Temurin 17 may be enough (EnsureJava)
  // The machine-wide packages, queued by PrepareAdmin and run in one elevated cmd (elevate_code.pas); steps 0..QRan-1 ran
  QId, QTitle, QCmd: TArrayOfString;
  QCode: array of Integer;
  QBefore: array of Boolean;   // was the package's companion (Npcap, Temurin) there before the run
  QRan: Integer;
  QDeclined: Boolean;   // the user said No once: never asked again during this install

// The packages whose installers asked for permission in the VM test, plus Java 21 and WebView2 (machine-wide too).
// Everything else (Python, Trivy, Gitleaks, the other portable tools) keeps installing for this user only, unelevated:
// an elevated run as another administrator account would put them in that account's profile.
function InstallNeedsAdmin(const Pkg: String): Boolean;
begin
  Result := (Pkg = GIT_PKG) or (Pkg = NODE_PKG) or (Pkg = NMAP_PKG) or (Pkg = ZAP_PKG) or (Pkg = JAVA_PKG) or (Pkg = WV2_PKG);
end;

function QueueIndex(const Pkg: String): Integer;
var
  i: Integer;
begin
  Result := -1;
  for i := 0 to GetArrayLength(QId) - 1 do
    if QId[i] = Pkg then
      Result := i;
end;

function Queued(const Pkg: String): Boolean;
begin
  Result := QueueIndex(Pkg) >= 0;
end;

procedure Queue(const Pkg, Title, Cmd: String; Before: Boolean);
var
  n: Integer;
begin
  n := GetArrayLength(QId);
  SetArrayLength(QId, n + 1);
  SetArrayLength(QTitle, n + 1);
  SetArrayLength(QCmd, n + 1);
  SetArrayLength(QCode, n + 1);
  SetArrayLength(QBefore, n + 1);
  QId[n] := Pkg;
  QTitle[n] := Title;
  QCmd[n] := Cmd;
  QCode[n] := -1;
  QBefore[n] := Before;
end;

// Runs the queued steps that have not run yet in one elevated cmd: one permission prompt. Started without waiting, then
// polled with the message pump, so the window stays movable. No means -2 for each step ("already reported").
procedure RunQueue;
var
  Ids, Cmds, Lines: TArrayOfString;
  i, n, Err, Step: Integer;
  Results, Done, Names: String;
  t0: Cardinal;
  Ok: Boolean;
begin
  n := GetArrayLength(QId) - QRan;
  if n <= 0 then
    Exit;
  SetArrayLength(Ids, n);
  SetArrayLength(Cmds, n);
  Names := '';
  for i := 0 to n - 1 do
  begin
    Ids[i] := QId[QRan + i];
    Cmds[i] := QCmd[QRan + i];
    if Names <> '' then
      Names := Names + ', ';
    Names := Names + QTitle[QRan + i];
  end;
  Results := ExpandConstant('{tmp}\elevated-' + IntToStr(QRan) + '.txt');
  Done := ExpandConstant('{tmp}\elevated-' + IntToStr(QRan) + '.done');
  DeleteFile(Results);
  DeleteFile(Done);
  if not WizardSilent then
  begin
    WizardForm.StatusLabel.Caption := 'Windows asks once for permission ("Windows Command Processor") to install: ' + Names;
    Pump;   // draw the text before ShellExec blocks behind the prompt
  end;
  Log('One Windows permission prompt for: ' + Names);
  t0 := GetTickCount;
  Err := 0;
  if QDeclined then
    Ok := False
  else
    Ok := ShellExec('runas', ExpandConstant('{cmd}'), ElevArgs(ElevLine(Ids, Cmds, Results, Done)), '', SW_HIDE, ewNoWait, Err);
  if not Ok then
  begin
    QDeclined := True;
    for i := QRan to GetArrayLength(QId) - 1 do
      QCode[i] := -2;
    QRan := GetArrayLength(QId);
    Failed := Failed + '- Windows permission was not given, so these were not installed: ' + Names + '.' + #13#10 +
              '  Install them later from the Tools screen.' + #13#10;
    Log('Windows permission was not given (code ' + IntToStr(Err) + '): skipped ' + Names);
    Exit;
  end;
  Step := -1;
  for i := 1 to 144000 do   // 144000 x 50 ms = 2 hours
  begin
    if FileExists(Done) then
      Break;
    if (i mod 20 = 1) and not WizardSilent then   // once a second: which install is running now
    begin
      if not LoadStringsFromFile(Results, Lines) then
        SetArrayLength(Lines, 1);   // nothing written yet: the first one
      if (GetArrayLength(Lines) - 1 <> Step) and (GetArrayLength(Lines) - 1 < n) then
      begin
        Step := GetArrayLength(Lines) - 1;   // the first line is "start"
        if Step < 0 then
          Step := 0;
        WizardForm.StatusLabel.Caption := 'Installing ' + QTitle[QRan + Step] + ' (' + IntToStr(Step + 1) + ' of ' +
                                          IntToStr(n) + ', this can take several minutes)...';
      end;
    end;
    Pump;
    Sleep(50);
  end;
  if not LoadStringsFromFile(Results, Lines) then
    SetArrayLength(Lines, 0);
  for i := 0 to GetArrayLength(Lines) - 1 do
    Log('Elevated: ' + Lines[i]);   // "<id> <exit code> <time it ended>", after "start <time>"
  for i := 0 to n - 1 do
    QCode[QRan + i] := ElevCode(Lines, Ids[i]);
  Log('The elevated installs took ' + IntToStr((GetTickCount - t0) div 1000) + ' s');
  QRan := GetArrayLength(QId);
end;

// Exit codes are small; -2 means "winget is missing" or "permission was not given": already reported once, so callers
// add no line of their own. A machine-wide package PrepareAdmin queued has already run: its code is returned. One it did
// not foresee (Java 21 when ZAP's Temurin did not come) runs on its own, with a second prompt.
function WingetRun(const Pkg, Title, Cmd: String): Integer;
var
  i: Integer;
begin
  if not WingetOk then
    Result := -2
  else if InstallNeedsAdmin(Pkg) then
  begin
    if not Queued(Pkg) then
    begin
      Queue(Pkg, Title, Cmd, False);
      RunQueue;
    end;
    i := QueueIndex(Pkg);
    Result := QCode[i];
  end
  else
    Result := RunCmd(Cmd);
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
              '  ScanSeal and use the Setup screen.' + #13#10;
    Log('FAILED winget not found');
  end;
end;

// Asks the app itself (--check-java, --check-webview2): one source of truth for what counts as installed. Run directly,
// not through cmd, so the path needs no quoting tricks.
function AppCheck(const Flag: String): Boolean;
begin
  Result := ExecRc(ExpandConstant('{app}\ScanSeal.exe'), Flag) = 0;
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
  if not Queued(WV2_PKG) and AppCheck('--check-webview2') then   // queued: PrepareAdmin found it missing and ran it
  begin
    Log('WebView2 runtime found, left as it is.');
    Exit;
  end;
  if Queued(WV2_PKG) then
    Log(WV2_PKG + ': installed in the elevated run above')
  else
    Log('No WebView2 runtime found: installing ' + WV2_PKG);
  if not WizardSilent then
    WizardForm.StatusLabel.Caption := 'Installing the WebView2 runtime (Windows may ask for permission)...';
  rc := WingetRun(WV2_PKG, 'WebView2 runtime', WV2_INSTALL);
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
  if not Queued(GIT_PKG) and GitFound then
  begin
    Log('Git found, left as it is.');
    Exit;
  end;
  if Queued(GIT_PKG) then
    Log(GIT_PKG + ': installed in the elevated run above')
  else
    Log('No Git found: installing ' + GIT_PKG);
  if not WizardSilent then
    WizardForm.StatusLabel.Caption := 'Installing Git (needed by Gitleaks, this can take a few minutes)...';
  rc := WingetRun(GIT_PKG, 'Git', GIT_INSTALL);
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
  if not Queued(JAVA_PKG) and JavaFound then
  begin
    Log('Java 17 or newer found, left as it is.');
    JavaDeferred := False;
    Exit;
  end;
  if MayDefer and not Queued(JAVA_PKG) and WizardIsComponentSelected('grp_dast\tool_zap') then
  begin
    Log('No Java 17 or newer yet: ZAP is ticked and brings Temurin 17, so Java is checked again after the tools.');
    JavaDeferred := True;
    Exit;
  end;
  JavaDeferred := False;
  if Queued(JAVA_PKG) then
    Log(JAVA_PKG + ': installed in the elevated run above')
  else
    Log('No Java 17 or newer found: installing ' + JAVA_PKG);
  if not WizardSilent then
    WizardForm.StatusLabel.Caption := 'Installing Java 21 (needed by ZAP, this can take a few minutes)...';
  rc := WingetRun(JAVA_PKG, JAVA_TITLE, JAVA_INSTALL);
  if rc = 0 then
    Remember('winget|' + JAVA_PKG + '|' + JAVA_TITLE);
  if JavaFound or (rc = -2) then   // second check: also proves the app finds the new JDK although this process has the old PATH
    Exit;
  if rc = 0 then
    Failed := Failed + '- Java 21: installed, but ScanSeal cannot find it. Restart the computer, then open the Tools screen.' + #13#10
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
  rc := WingetRun(PY_PKG, 'Python', PY_INSTALL);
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
    Failed := Failed + '- Python: installed, but ScanSeal cannot find it. Restart the computer, then open the Tools screen.' + #13#10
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
  rc := ExecRc(ExpandConstant('{app}\ScanSeal.exe'), '--refresh-databases');
  if rc = 0 then
    Log('Vulnerability databases are up to date.')
  else
    Log('Vulnerability database download did not finish (code ' + IntToStr(rc) + '): the first online scan downloads it.');
end;

// Each pip tool gets its own venv in {app}\pytools\<id> (plan 10.7): its dependencies cannot clash with another tool's
// or the user's packages, and uninstalling deletes the folder with all of them. A half-made venv is removed.
// pip walks every PATH folder; under Setup a user-made junction on PATH (e.g. %USERPROFILE%\.lmstudioin) fails with
// WinError 448 "untrusted mount point" and the whole install with it. pip needs no PATH, so it gets only Windows' own.
const
  PIP_PATH = 'set "PATH=%SystemRoot%\System32;%SystemRoot%"&& ';

function InstallPipTool(const Py, Pkg: String): Integer;
var
  Venv, OutLog: String;
  Said: AnsiString;
begin
  Venv := ExpandConstant('{app}\pytools\') + Pkg;
  OutLog := ExpandConstant('{tmp}\pip-') + Pkg + '.log';   // the error text goes in the setup log: an exit code alone says nothing
  Result := RunCmd('"' + Py + '" -m venv --clear --without-pip "' + Venv + '" > "' + OutLog + '" 2>&1');   // --clear: a venv whose Python was uninstalled is made anew
  if Result = 0 then   // pip separately: inside venv a failing ensurepip shows only its exit code, here its own error
    Result := RunCmd(PIP_PATH + '"' + Venv + '\Scripts\python.exe" -m ensurepip --default-pip > "' + OutLog + '" 2>&1');
  if Result = 0 then
    // no cache: it stayed in %LOCALAPPDATA%\pip after uninstall. The variable too, because VM run 5 still wrote a cache file
    // during sslyze's install despite the flag (a build step that runs its own pip does not get the flag, but gets the variable).
    Result := RunCmd(PIP_PATH + 'set PIP_NO_CACHE_DIR=1&& "' + Venv + '\Scripts\python.exe" -m pip install --disable-pip-version-check --no-cache-dir ' + Pkg + ' > "' + OutLog + '" 2>&1');
  if Result <> 0 then
  begin
    if LoadStringFromFile(OutLog, Said) then
      Log(Pkg + ' output: ' + Copy(String(Said), 1, 2000));
    DelTree(Venv, True, True, True);
  end;
end;

// Finds the missing machine-wide packages first and installs them all in one elevated run, so Windows asks once, at the
// start (VM run 4: five prompts spread over the install). The Ensure* steps and the tool loop below then take the codes.
// Java 21 is queued only when ZAP is not being installed: ZAP's Temurin 17 usually covers it.
procedure PrepareAdmin;
var
  i: Integer;
  ZapQueued: Boolean;
begin
  if not WingetOk then
    Exit;
  if not WizardSilent then
    WizardForm.StatusLabel.Caption := 'Checking which programs need Windows permission to install...';
  if not AppCheck('--check-webview2') then
    Queue(WV2_PKG, 'WebView2 runtime', WV2_INSTALL, False);
  if not GitFound then
    Queue(GIT_PKG, 'Git', GIT_INSTALL, False);
  ZapQueued := False;
  for i := 0 to GetArrayLength(Tools) - 1 do
    if WizardIsComponentSelected(Tools[i].Comp) and (Tools[i].Kind = 'winget') and InstallNeedsAdmin(Tools[i].Pkg) and
       (RunCmd(Tools[i].Check) <> 0) then
    begin
      Queue(Tools[i].Pkg, Tools[i].Title, Tools[i].Install, CompanionPresent(CompanionOf(Tools[i].Pkg)));
      if Tools[i].Pkg = ZAP_PKG then
        ZapQueued := True;
    end;
  if not ZapQueued and not JavaFound then
    Queue(JAVA_PKG, JAVA_TITLE, JAVA_INSTALL, False);
  RunQueue;
end;

procedure InstallTools;
var
  i, q, rc: Integer;
  Hint, Py: String;
  Present, Before: Boolean;
begin
  EnsureWinget;
  RegisterTools;
  PrepareAdmin;
  EnsureWebView2;
  EnsureJava(True);
  EnsurePython(Py);
  EnsureGit;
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
    q := QueueIndex(Tools[i].Pkg);
    if q >= 0 then   // PrepareAdmin found it missing and has already run it
      Present := False
    else if Tools[i].Kind = 'pip' then   // the app's own lookup: any copy it can run counts, not only one Python's packages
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
    if q >= 0 then
      Before := QBefore[q]   // looked at before the elevated run installed it
    else
      Before := CompanionPresent(CompanionOf(Tools[i].Pkg));
    if Tools[i].Kind = 'pip' then
      rc := InstallPipTool(Py, Tools[i].Pkg)
    else
      rc := WingetRun(Tools[i].Pkg, Tools[i].Title, Tools[i].Install);
    if rc = 0 then
    begin
      if Tools[i].Kind <> 'pip' then   // a pip tool lives in {app}\pytools, which the uninstaller deletes as a whole
      begin
        Remember(Tools[i].Kind + '|' + Tools[i].Pkg + '|' + Tools[i].Title);
        RememberCompanion(Tools[i].Pkg, Before);
      end;
    end
    else if rc = -2 then
      Log('SKIPPED ' + Tools[i].Title + ': winget is missing or Windows permission was not given')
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
    SuppressibleMsgBox('ScanSeal is installed, but these tools could not be installed:' + #13#10#13#10 + Failed,
                       mbInformation, MB_OK, IDOK);   // suppressible: /SUPPRESSMSGBOXES installs stay unattended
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
  rc := RunCmd('taskkill /IM ScanSeal.exe /T /F >nul 2>&1');
  rc := RunCmd('taskkill /IM scanseal-cli.exe /T /F >nul 2>&1');
  Script := ExpandConstant('{tmp}\sa-stop-zap.ps1');
  SaveStringToFile(Script,
    'Get-CimInstance Win32_Process | Where-Object { $_.Name -eq "java.exe" -and $_.CommandLine -like "*\.scanseal\zap*" } | ' +
    'ForEach-Object { Stop-Process -Id $_.ProcessId -Force }', False);
  rc := ExecRc('powershell.exe', '-NoProfile -ExecutionPolicy Bypass -File "' + Script + '"');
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
    // both appeared on a clean VM with only ZAP and ScanSeal installed; they are caches and are made again on demand
    DelTree(Local + '\org.graalvm.polyglot', True, True, True);
    DelTree(Home + '\.cache\selenium', True, True, True);
    RemoveDir(Home + '\.cache');
    DelTree(Home + '\.scanseal\zap', True, True, True);   // ZAP's home (zap_tool.py): its settings and session database
  end
  else if Title = 'Syft' then
  begin
    DelTree(Local + '\cache\syft', True, True, True);
    RemoveDir(Local + '\cache');
  end
  else if Title = 'SQLMap' then
    DelTree(Local + '\sqlmap', True, True, True)
  else if Title = 'ffuf' then
    DelTree(Local + '\ffuf', True, True, True)
  else if Title = 'Checkov' then
    DelTree(Local + '\checkov', True, True, True)
  else if Title = 'Semgrep' then
  begin
    DelTree(Home + '\.semgrep', True, True, True);
    DelTree(ExpandConstant('{%TEMP}') + '\semgrep-mcp', True, True, True);   // its MCP scratch folder
    DeleteFile(Home + '\.cache\semgrep_version');
    RemoveDir(Home + '\.cache');
  end;
end;

// Deletes Dir and its subfolders when none of them holds a file: RemoveDir only ever deletes an empty folder, so a file
// anywhere keeps it. Links (reparse points, $400) are not entered.
function RemoveEmptyTree(const Dir: String): Boolean;
var
  F: TFindRec;
begin
  if FindFirst(Dir + '\*', F) then
  try
    repeat
      if (F.Name <> '.') and (F.Name <> '..') and ((F.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0) and
         ((F.Attributes and $400) = 0) then
        RemoveEmptyTree(Dir + '\' + F.Name);
    until not FindNext(F);
  finally
    FindClose(F);
  end;
  Result := RemoveDir(Dir);
end;

// A winget portable package (Trivy, Gitleaks, ...) leaves its folder in WinGet\Packages with no files in it (VM run 4:
// six such folders stayed). Tried again after a pause in case winget still holds it; Pkg passed IsSafeId, so it holds no
// wildcard or path.
procedure RemoveEmptyWingetFolders(const Pkg: String);
var
  F: TFindRec;
  Base: String;
begin
  Base := ExpandConstant('{localappdata}') + '\Microsoft\WinGet\Packages\';
  if FindFirst(Base + Pkg + '_*', F) then
  try
    repeat
      if ((F.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0) and ((F.Attributes and $400) = 0) then
      begin
        if not RemoveEmptyTree(Base + F.Name) then
        begin
          Sleep(2000);
          RemoveEmptyTree(Base + F.Name);
        end;
        if DirExists(Base + F.Name) then
          Log('Left ' + Base + F.Name + ': not empty or in use')
        else
          Log('Removed empty folder ' + Base + F.Name);
      end;
    until not FindNext(F);
  finally
    FindClose(F);
  end;
end;

// The Python uninstaller leaves empty %LOCALAPPDATA%\Programs\Python\Python3xx folders (with empty subfolders). Only empty ones go.
procedure RemoveEmptyPythonFolders;
var
  F: TFindRec;
  Base: String;
begin
  Base := ExpandConstant('{localappdata}') + '\Programs\Python\';
  if FindFirst(Base + 'Python3*', F) then
  try
    repeat
      if ((F.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0) and ((F.Attributes and $400) = 0) then
        RemoveEmptyTree(Base + F.Name);   // VM run 6: an empty Lib\site-packages inside kept the folder
    until not FindNext(F);
  finally
    FindClose(F);
  end;
  RemoveDir(Base);
end;

// DelTree, but never through a link (a junction could point at a folder that is not the tool's).
procedure DelTreeNoLink(const Path: String);
var
  F: TFindRec;
  IsLink: Boolean;
begin
  if (Path = '') or not DirExists(Path) then
    Exit;
  IsLink := True;
  if FindFirst(Path, F) then
  try
    IsLink := (F.Attributes and $400) <> 0;
  finally
    FindClose(F);
  end;
  if IsLink then
    Log('Left ' + Path + ': it is a link')
  else
    WaitRun('rmdir /s /q "' + Path + '"');   // not DelTree: 14,500 template files would freeze the window
end;

// Nuclei leaves a scratch folder named nuclei plus digits in %TEMP% per run. Only a folder named exactly so goes.
procedure RemoveNucleiTempFolders;
var
  F: TFindRec;
  Base, Rest: String;
  I: Integer;
  Digits: Boolean;
begin
  Base := ExpandConstant('{%TEMP}');
  if Base = '' then
    Exit;
  Base := Base + '\';
  if FindFirst(Base + 'nuclei*', F) then
  try
    repeat
      if ((F.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0) and ((F.Attributes and $400) = 0) then
      begin
        Rest := Copy(F.Name, 7, 64);
        Digits := Rest <> '';
        for I := 1 to Length(Rest) do
          if (Rest[I] < '0') or (Rest[I] > '9') then
            Digits := False;
        if Digits then
          DelTreeNoLink(Base + F.Name);
      end;
    until not FindNext(F);
  finally
    FindClose(F);
  end;
end;

// Bandit (through stevedore) caches entry points in %LOCALAPPDATA%\Python Entry Points, one JSON file per Python, named by
// a hash. Other Python programs share the folder: only files whose sys.prefix is one of this app's venvs go (VM run 7).
procedure RemoveEntryPointCache;
var
  F: TFindRec;
  Base, Needle: String;
  Text: AnsiString;
  Seen, Gone: Integer;
begin
  Seen := 0;
  Gone := 0;
  Base := ExpandConstant('{localappdata}') + '\Python Entry Points';
  Needle := ExpandConstant('{app}') + '\pytools\';
  StringChangeEx(Needle, '\', '\\', True);             // JSON escapes each backslash
  Needle := Lowercase('"sys.prefix": "' + Needle);
  if FindFirst(Base + '\*', F) then
  try
    repeat
      if (F.Attributes and FILE_ATTRIBUTE_DIRECTORY) = 0 then
      begin
        Seen := Seen + 1;
        if LoadStringFromFile(Base + '\' + F.Name, Text) and (Pos(Needle, Lowercase(String(Text))) > 0) then
          if DeleteFile(Base + '\' + F.Name) then
            Gone := Gone + 1;
      end;
    until not FindNext(F);
  finally
    FindClose(F);
  end;
  Log('Entry-point cache: ' + IntToStr(Gone) + ' of ' + IntToStr(Seen) + ' file(s) were this app''s and removed; matched on ' + Needle);
  RemoveDir(Base);   // only when no other program's cache is left
end;

// Folders the downloaded tools write when they run; removed only when the app downloaded the tool itself (its {app}\bin
// copy is still there). The nuclei templates (about 14,500 files), Local\nuclei, katana and dalfox stayed in VM run 4.
procedure RemoveDownloadedToolConfig;
var
  Roam, Local, Home: String;
begin
  Roam := ExpandConstant('{userappdata}');
  Local := ExpandConstant('{localappdata}');
  Home := ExpandConstant('{%USERPROFILE}');
  if DirExists(ExpandConstant('{app}\bin\nuclei')) then
  begin
    RemoveNucleiTempFolders;
    DelTreeNoLink(Roam + '\nuclei');
    DelTreeNoLink(Roam + '\uncover');      // nuclei's own dependency tool
    DelTreeNoLink(Local + '\nuclei');
    if Home <> '' then
      DelTreeNoLink(Home + '\nuclei-templates');
  end;
  if DirExists(ExpandConstant('{app}\bin\httpx')) then
    DelTreeNoLink(Roam + '\httpx');
  if DirExists(ExpandConstant('{app}\bin\katana')) then
  begin
    DelTreeNoLink(Roam + '\katana');
    if Home <> '' then
      DelTreeNoLink(Home + '\.config\katana');
  end;
  if (Home <> '') and DirExists(ExpandConstant('{app}\bin\dalfox')) then
    DelTreeNoLink(Home + '\.config\dalfox');
  if Home <> '' then
    RemoveDir(Home + '\.config');   // only when empty: other programs keep settings there too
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
      rc := RunCmd('winget uninstall --id ' + Pkg + ' --exact --silent');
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
  // Not started and waited for in one call: that would freeze the window. The helper writes the result file when it is
  // done (written under another name and renamed, so a half-written file is never read).
  if ShellExec('runas', ExpandConstant('{app}\ScanSeal.exe'), '--remove-packages "' + ResultFile + '"' + AdminIds,
               '', SW_HIDE, ewNoWait, Err) then
  begin
    if not WaitForFile(ResultFile, 1800) then
      Log('The elevated removal wrote no result within 30 minutes');
  end
  else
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
    Result := ExpandConstant('{%USERPROFILE}') + '\.scanseal';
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
  Form := CreateCustomForm(ScaleX(520), ScaleY(600), False, False);   // VM run 4: the list scrolled with space left below it
  try
    Form.Caption := 'Uninstall ScanSeal';

    Intro := TNewStaticText.Create(Form);
    Intro.Parent := Form;
    Intro.Left := ScaleX(12);
    Intro.Top := ScaleY(12);
    Intro.Width := Form.ClientWidth - ScaleX(24);
    Intro.WordWrap := True;
    Intro.Caption := 'The app is always removed. Choose what else goes with it. ' +
                     'Scanners that were on this computer before ScanSeal are not listed and stay.';

    UList := TNewCheckListBox.Create(Form);
    UList.Parent := Form;
    UList.Left := ScaleX(12);
    UList.Top := ScaleY(52);
    UList.Width := Form.ClientWidth - ScaleX(24);
    UList.Height := Form.ClientHeight - UList.Top - ScaleY(100 + 49);   // fills the form; 100 for the warning, 49 for the buttons

    Group := False;
    for i := 0 to GetArrayLength(UItems) - 1 do
      if UItems[i].Comp = 'tool' then
      begin
        if not Group then
          UList.AddGroup('Scanners ScanSeal installed', '', 0, nil);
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
// history, so they always go (plan 10.14); the app removes only its own ScanSeal/ai/* entries.
procedure RemoveAiKeys;
begin
  if FileExists(ExpandConstant('{app}\ScanSeal.exe')) then
    Log('AI keys removed, exit code ' + IntToStr(ExecRc(ExpandConstant('{app}\ScanSeal.exe'), '--remove-ai-keys')));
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
    if DirExists(ExpandConstant('{app}\pytools\sqlmap')) then
      RemoveToolCache('SQLMap');
    RemoveDownloadedToolConfig;
    RemoveEntryPointCache;     // before [UninstallDelete]: it reads {app} to recognise the app's venvs
    RemoveInstalledTools;
    RemoveAiKeys;
    RemoveUserData;
  end
  else if CurUninstallStep = usPostUninstall then
    RemoveDir(ExpandConstant('{localappdata}') + '\Programs');   // only when empty: this is {autopf}, other programs install there too
end;
