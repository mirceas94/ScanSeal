// ---- Waiting without freezing the window (plan 10.15) ------------------------------------------------------------
// Exec with ewWaitUntilTerminated blocks the wizard's message loop: in the VM test the window could not even be moved
// during a 14-minute install. Instead the child runs without waiting, from a small batch file that writes its exit code
// to a file, and the wizard handles its window messages while it polls for that file.
// Included by installer.iss and by tests/wait_check.iss, which runs it for real.
type
  TMsg = record
    hwnd: LongInt; message: LongInt; wParam: LongInt; lParam: LongInt; time: LongInt; ptx: LongInt; pty: LongInt;
  end;
function PeekMessage(var M: TMsg; H: LongInt; Lo, Hi, Rm: LongInt): LongInt; external 'PeekMessageW@user32.dll stdcall';
function TranslateMessage(var M: TMsg): LongInt; external 'TranslateMessage@user32.dll stdcall';
function DispatchMessage(var M: TMsg): LongInt; external 'DispatchMessageW@user32.dll stdcall';
function GetTickCount: Cardinal; external 'GetTickCount@kernel32.dll stdcall';

var
  WaitSeq: Integer;

procedure Pump;
var
  M: TMsg;
begin
  while PeekMessage(M, 0, 0, 0, 1) <> 0 do   // 1 = PM_REMOVE
  begin
    TranslateMessage(M);
    DispatchMessage(M);
  end;
end;

// Waits until Path exists, at most Seconds, with the window kept alive. True when it appeared.
function WaitForFile(const Path: String; Seconds: Integer): Boolean;
var
  i: Integer;
begin
  for i := 1 to Seconds * 20 do   // 20 x 50 ms = 1 s
  begin
    if FileExists(Path) then
      Break;
    Pump;
    Sleep(50);
  end;
  Result := FileExists(Path);
end;

// Runs one command line and returns its exit code, or -1 if it could not start or ran past an hour.
// Used by the uninstaller too: its progress window froze the same way (VM run 4).
function WaitRun(const Line: String): Integer;
var
  Bat, RcFile, Body: String;
  Code: AnsiString;
  rc, i: Integer;
  t0: Cardinal;
begin
  t0 := GetTickCount;
  WaitSeq := WaitSeq + 1;
  Bat := ExpandConstant('{tmp}\wait' + IntToStr(WaitSeq) + '.cmd');
  RcFile := ExpandConstant('{tmp}\wait' + IntToStr(WaitSeq) + '.rc');
  Body := Line;
  StringChangeEx(Body, '%', '%%', True);   // a batch file expands %...%; the command line did not
  // The command runs in a child cmd, as it did with Exec: an "exit" in it then cannot end the batch file before the
  // exit code is written (/S: cmd drops only the outer quotes). ">file echo" and not "echo 0>file": "0>" would
  // redirect handle 0. Written to .tmp, then renamed, so the poll never reads a half-written file.
  Result := -1;
  if not SaveStringToFile(Bat, '@"%ComSpec%" /D /S /C "' + Body + '"' + #13#10 + '@>"' + RcFile + '.tmp" echo %errorlevel%' + #13#10 +
                          '@move /y "' + RcFile + '.tmp" "' + RcFile + '" >nul' + #13#10, False) then
    Exit;
  if Exec(ExpandConstant('{cmd}'), '/C "' + Bat + '"', '', SW_HIDE, ewNoWait, rc) then
    for i := 1 to 72000 do   // 72000 x 50 ms = 1 hour
    begin
      if FileExists(RcFile) then
      begin
        if LoadStringFromFile(RcFile, Code) then
          Result := StrToIntDef(Trim(String(Code)), -1);
        Break;
      end;
      Pump;
      Sleep(50);
    end;
  if not FileExists(RcFile) then
    Log('Gave up waiting for: ' + Line)
  else if GetTickCount - t0 >= 2000 then   // where the install minutes go; the many quick checks are left out
    Log(Line + ': exit code ' + IntToStr(Result) + ' after ' + IntToStr((GetTickCount - t0) div 1000) + ' s');
  DeleteFile(Bat);
  DeleteFile(RcFile);
end;
