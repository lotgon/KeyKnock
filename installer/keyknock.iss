; The installer of KeyKnock (Inno Setup 6). Built and tried by .github/workflows/installer.yml:
;   iscc /DVersion=0.2.0 /DFiles=<folder with the programs and licenses> installer\keyknock.iss
; Without its pages, for an AI agent:  KeyKnock-Setup-0.2.0.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
; Exit codes: 0 installed, 7 nothing was changed (the reason is in the file of /LOG=<file>), others: see Inno Setup.

[Setup]
AppId={{B7A4C3E2-5D0F-4C55-9E0B-6C0D5A3A7F11}
AppName=KeyKnock
AppVersion={#Version}
AppPublisher=KeyKnock contributors
AppPublisherURL=https://github.com/lotgon/KeyKnock
AppSupportURL=https://github.com/lotgon/KeyKnock/issues
VersionInfoVersion={#Version}
OutputBaseFilename=KeyKnock-Setup-{#Version}
OutputDir=output
; only an administrator can replace files there, so no program of the user can put another KeyKnock in place of this one
DefaultDirName={autopf}\KeyKnock
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
WizardStyle=modern
SetupIconFile=..\rust\tray\keyknock.ico
UninstallDisplayIcon={app}\KeyKnock.exe
UninstallDisplayName=KeyKnock
ChangesEnvironment=yes
; PrepareToInstall does it: KeyKnock ends in its own way, and a program that "kk run" has started goes on
CloseApplications=no
; the value under HKCU is only taken away, see [Registry]
UsedUserAreasWarning=no
Compression=lzma2/max
SolidCompression=yes

[Messages]
ConfirmUninstall=Remove %1 from this computer?%n%nYour secrets stay: they are in the folder .keyknock of your user folder, and the backups where you have put them. Without KeyKnock no program gets a secret.

[Files]
Source: "{#Files}\KeyKnock.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Files}\kk.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Files}\bao.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Files}\OpenBao-LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Files}\OpenBao-SOURCE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\KeyKnock"; Filename: "{app}\KeyKnock.exe"

[Registry]
; KeyKnock itself sets it for its user
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "KeyKnock"; Flags: dontcreatekey uninsdeletevalue

[Run]
; through Explorer: as the user, not as administrator, and not as a child of the terminal or the agent that runs this
Filename: "{win}\explorer.exe"; Parameters: """{app}\KeyKnock.exe"""; Flags: nowait runasoriginaluser

[UninstallDelete]
Type: files; Name: "{app}\*.old"

[Code]
const
  WM_CLOSE = $0010;
  SYNCHRONIZE = $00100000;
  MainWindow = 'KeyKnock in the background'; // MAIN_WINDOW in rust/tray/src/main.rs
  PathKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

var
  WasRunning, IsDone: Boolean;
  OldNames: array [0..2] of String;

function GetWindowThreadProcessId(Window: HWND; var Process: Cardinal): Cardinal; external 'GetWindowThreadProcessId@user32.dll stdcall';
function OpenProcess(Access: Cardinal; Inherit: BOOL; Process: Cardinal): THandle; external 'OpenProcess@kernel32.dll stdcall';
function WaitForSingleObject(Handle: THandle; Milliseconds: Cardinal): Cardinal; external 'WaitForSingleObject@kernel32.dll stdcall';
function CloseHandle(Handle: THandle): BOOL; external 'CloseHandle@kernel32.dll stdcall';

function InUse(Name: String): Boolean;
var
  Stream: TFileStream;
begin
  Result := False;
  if FileExists(Name) then
    try
      Stream := TFileStream.Create(Name, fmOpenReadWrite);
      Stream.Free;
    except
      Result := True;
    end;
end;

{ KeyKnock finishes a change, a backup or a new phrase and ends OpenBao. False: it still runs after half a minute.
  Its window goes first. The new one would find the store in use, so the process is waited for: it may be one from another folder. }
function CloseKeyKnock(): Boolean;
var
  I: Integer;
  Window: HWND;
  Id: Cardinal;
  Process: THandle;
begin
  Result := False;
  Process := 0;
  for I := 0 to 60 do
  begin
    Window := FindWindowByWindowName(MainWindow);
    if Window <> 0 then
    begin
      WasRunning := True;
      if Process <> 0 then
        CloseHandle(Process);
      GetWindowThreadProcessId(Window, Id);
      Process := OpenProcess(SYNCHRONIZE, False, Id);
      if I mod 10 = 0 then
        PostMessage(Window, WM_CLOSE, 0, 0);
    end
    else if ((Process = 0) or (WaitForSingleObject(Process, 0) = 0)) and not InUse(ExpandConstant('{app}\KeyKnock.exe')) and not InUse(ExpandConstant('{app}\bao.exe')) then
    begin
      Result := True;
      break;
    end;
    Sleep(500);
  end;
  if Process <> 0 then
    CloseHandle(Process);
end;

function ProgramFile(I: Integer): String;
begin
  case I of
    0: Result := ExpandConstant('{app}\KeyKnock.exe');
    1: Result := ExpandConstant('{app}\bao.exe');
  else
    Result := ExpandConstant('{app}\kk.exe');
  end;
end;

{ A kk.exe that runs can not be replaced, but it can get another name; it is deleted by a later installation. }
function OldName(Name: String): String;
var
  I: Integer;
begin
  I := 0;
  repeat
    I := I + 1;
    Result := Name + '.' + IntToStr(I) + '.old';
  until not FileExists(Result) or DeleteFile(Result);
end;

procedure PutBack();
var
  I: Integer;
begin
  for I := 0 to 2 do
    if (OldNames[I] <> '') and FileExists(OldNames[I]) then
    begin
      DeleteFile(ProgramFile(I));
      RenameFile(OldNames[I], ProgramFile(I));
      OldNames[I] := '';
    end;
end;

{ All of the three programs are replaced or none. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  I: Integer;
begin
  Result := '';
  if not CloseKeyKnock() then
  begin
    Result := 'KeyKnock is still running. Close its windows, choose "Exit" in the menu of its key icon near the clock, and start this again. Nothing was changed.';
    exit;
  end;
  for I := 0 to 2 do
    if FileExists(ProgramFile(I)) then
    begin
      OldNames[I] := OldName(ProgramFile(I));
      if not RenameFile(ProgramFile(I), OldNames[I]) then
      begin
        OldNames[I] := '';
        PutBack();
        Result := ProgramFile(I) + ' is in use by another program. Nothing was changed.';
        exit;
      end;
    end;
end;

procedure DeleteOld();
var
  Found: TFindRec;
begin
  if FindFirst(ExpandConstant('{app}\*.old'), Found) then
    try
      repeat
        DeleteFile(ExpandConstant('{app}\') + Found.Name); // one that still runs stays until the next time
      until not FindNext(Found);
    finally
      FindClose(Found);
    end;
end;

{ The folder at the end of PATH, once, or not at all. }
procedure SetPath(Wanted: Boolean);
var
  Path, Folder: String;
  At: Integer;
begin
  if not RegQueryStringValue(HKLM, PathKey, 'Path', Path) then
    exit; // never write a PATH of our folder only
  Folder := ExpandConstant('{app}');
  At := Pos(';' + Lowercase(Folder) + ';', ';' + Lowercase(Path) + ';');
  if Wanted and (At = 0) then
  begin
    if (Path <> '') and (Path[Length(Path)] <> ';') then
      Path := Path + ';';
    RegWriteExpandStringValue(HKLM, PathKey, 'Path', Path + Folder);
  end;
  if not Wanted and (At > 0) then
  begin
    Delete(Path, At, Length(Folder) + 1);
    RegWriteExpandStringValue(HKLM, PathKey, 'Path', Path);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    IsDone := True; // from here on the new files count
    DeleteOld();
    SetPath(True);
  end;
end;

{ Stopped halfway or not possible: the programs of before come back, and KeyKnock runs again if it did. }
procedure DeinitializeSetup();
var
  Code: Integer;
begin
  if IsDone then
    exit;
  PutBack();
  if WasRunning and (FindWindowByWindowName(MainWindow) = 0) and FileExists(ProgramFile(0)) then
    ExecAsOriginalUser(ExpandConstant('{win}\explorer.exe'), '"' + ProgramFile(0) + '"', '', SW_SHOWNORMAL, ewNoWait, Code);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    if not CloseKeyKnock() then
    begin
      SuppressibleMsgBox('KeyKnock is still running. Choose "Exit" in the menu of its key icon near the clock, and start this again.', mbError, MB_OK, IDOK);
      Abort();
    end;
    if InUse(ExpandConstant('{app}\kk.exe')) then
      RenameFile(ExpandConstant('{app}\kk.exe'), OldName(ExpandConstant('{app}\kk.exe')));
    SetPath(False);
  end;
end;
