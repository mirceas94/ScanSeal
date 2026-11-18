; Runs wait_code.pas for real (tests/test_wait_code.py): exit codes, quoted programs, a % in the command, a missing
; program. Not shipped. Usage: wait_check.exe /VERYSILENT /OUT=<file>; the file gets one "name=value" line per case.
[Setup]
AppName=WaitCheck
AppVersion=1
DefaultDirName={tmp}\waitcheck
Uninstallable=no
PrivilegesRequired=lowest
OutputBaseFilename=wait_check
CreateAppDir=no

[Code]
#include "wait_code.pas"

function InitializeSetup: Boolean;
var
  Dest, Pct: String;
  Got: AnsiString;
begin
  Dest := ExpandConstant('{param:OUT}');
  Pct := ExpandConstant('{tmp}\pct.txt');
  SaveStringToFile(Dest, 'exit3=' + IntToStr(WaitRun('exit /b 3')) + #13#10, False);
  SaveStringToFile(Dest, 'exit7=' + IntToStr(WaitRun('exit 7')) + #13#10, True);
  SaveStringToFile(Dest, 'quoted5=' + IntToStr(WaitRun('"' + ExpandConstant('{cmd}') + '" /C exit 5')) + #13#10, True);
  SaveStringToFile(Dest, 'redirect0=' + IntToStr(WaitRun('ver >nul 2>&1')) + #13#10, True);
  SaveStringToFile(Dest, 'pctrc=' + IntToStr(WaitRun('>"' + Pct + '" echo 100%')) + #13#10, True);
  if not LoadStringFromFile(Pct, Got) then Got := 'none';
  SaveStringToFile(Dest, 'pcttext=' + Trim(String(Got)) + #13#10, True);
  SaveStringToFile(Dest, 'missing=' + IntToStr(WaitRun('no-such-program-xyz >nul 2>&1')) + #13#10, True);
  SaveStringToFile(Dest, 'slow0=' + IntToStr(WaitRun('ping -n 3 127.0.0.1 >nul')) + #13#10, True);
  // the Python version check of installer.iss: quotes, ";", "(" and "<=" inside the quoted part
  SaveStringToFile(Dest, 'pyver=' + IntToStr(WaitRun('"' + ExpandConstant('{param:PY}') +
                   '" -c "import sys; sys.exit(not (3, 9) <= sys.version_info[:2] <= (3, 99))"')) + #13#10, True);
  Result := False;
end;
