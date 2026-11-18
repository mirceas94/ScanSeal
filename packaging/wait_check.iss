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
#include "elevate_code.pas"

// The one-prompt line of installer.iss, run unelevated with the same cmd arguments: each step's own exit code,
// a 1 that must not become a "1>>" redirect, and a step with no line.
function ElevCheck: String;
var
  Ids, Cmds, Lines: TArrayOfString;
  Res, Done: String;
  rc: Integer;
begin
  SetArrayLength(Ids, 3);
  SetArrayLength(Cmds, 3);
  Ids[0] := 'A.One'; Cmds[0] := 'cmd /c exit 3';
  Ids[1] := 'B.Two'; Cmds[1] := 'cmd /c exit 1';
  Ids[2] := 'C.Three'; Cmds[2] := 'cmd /c exit 0';
  Res := ExpandConstant('{tmp}\elev.txt');
  Done := ExpandConstant('{tmp}\elev.done');
  Exec(ExpandConstant('{cmd}'), ElevArgs(ElevLine(Ids, Cmds, Res, Done)), '', SW_HIDE, ewWaitUntilTerminated, rc);
  if not LoadStringsFromFile(Res, Lines) then
    SetArrayLength(Lines, 0);
  Result := IntToStr(ElevCode(Lines, 'A.One')) + ',' + IntToStr(ElevCode(Lines, 'B.Two')) + ',' +
            IntToStr(ElevCode(Lines, 'C.Three')) + ',' + IntToStr(ElevCode(Lines, 'D.Missing')) + ',' +
            IntToStr(GetArrayLength(Lines));   // "start" plus one line per step, each with its time
  if not FileExists(Done) then
    Result := Result + ',nodone';
end;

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
  SaveStringToFile(Dest, 'elev=' + ElevCheck + #13#10, True);
  Result := False;
end;
