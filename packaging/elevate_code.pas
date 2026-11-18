// ---- One Windows permission prompt for the machine-wide winget installs (plan 10.15) -----------------------------
// The VM test showed five prompts (Git, Node.js, Nmap, ZAP and its Java), one per install. Those packages now run one
// after another in a single elevated cmd: installs started from an elevated process ask nothing more.
// The commands are on cmd's own command line, never in a file: a file in the user's temp folder could be swapped between
// writing it and the elevated run. Included by installer.iss and by wait_check.iss, which runs the line unelevated.

// /V:ON: !errorlevel! is read after each step (%errorlevel% would be read once, when the whole line is parsed).
// /S: cmd drops only the outer quotes.
function ElevArgs(const Line: String): String;
begin
  Result := '/V:ON /S /C "' + Line + '"';
end;

// Each step runs, then appends "<id> <exit code> <time>" to Results (the times show which install took the minutes);
// Done is written last. ">>file echo" and not "echo 3>>file": "3>>" would redirect handle 3. Paths are absolute: an
// elevated standard user has another %TEMP%.
function ElevLine(const Ids, Cmds: TArrayOfString; const Results, Done: String): String;
var
  i: Integer;
begin
  Result := '>"' + Results + '" echo start !time! & ';
  for i := 0 to GetArrayLength(Ids) - 1 do
    Result := Result + Cmds[i] + ' & >>"' + Results + '" echo ' + Ids[i] + ' !errorlevel! !time! & ';
  Result := Result + '>"' + Done + '" echo done';
end;

// The exit code Results gives for Id (the first word after it), or -1 when that step left no line.
function ElevCode(const Lines: TArrayOfString; const Id: String): Integer;
var
  i, p: Integer;
  L: String;
begin
  Result := -1;
  for i := 0 to GetArrayLength(Lines) - 1 do
  begin
    L := Trim(Lines[i]);
    if Pos(Id + ' ', L) = 1 then
    begin
      L := Trim(Copy(L, Length(Id) + 2, Length(L)));
      p := Pos(' ', L);
      if p > 0 then
        L := Copy(L, 1, p - 1);
      Result := StrToIntDef(L, -1);
    end;
  end;
end;
