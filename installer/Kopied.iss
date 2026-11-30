; Inno Setup 6 script for Kopied Desktop Edition v4.1
; Per-user installation under {localappdata}\Programs\Kopied (no UAC required).

[Setup]
AppId={{8F4B9A2E-5C71-4D19-B8E2-410C9A77D410}
AppName=Kopied
AppVersion=4.1.0
AppVerName=Kopied Desktop Edition 4.1.0
AppPublisher=Kopied
PrivilegesRequired=lowest
DefaultDirName={localappdata}\Programs\Kopied
DefaultGroupName=Kopied
DisableProgramGroupPage=yes
OutputDir=..\dist
OutputBaseFilename=Kopied_Setup
SetupIconFile=..\assets\kopied.ico
UninstallDisplayIcon={app}\Kopied.exe
AppMutex=Local\Kopied_Capture_Singleton,Local\Kopied_GUI_SingleInstance
CloseApplications=force
Compression=lzma2/fast
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "traystartup"; Description: "Show Kopied tray icon at Windows sign-in"; Flags: checkedonce
Name: "desktopicon"; Description: "Create a &desktop shortcut"; Flags: unchecked

[Files]
Source: "..\dist\Kopied\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{userprograms}\Kopied"; Filename: "{app}\Kopied.exe"
Name: "{userdesktop}\Kopied"; Filename: "{app}\Kopied.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "KopiedTray"; ValueData: """{app}\Kopied.exe"" --minimized"; Flags: uninsdeletevalue; Tasks: traystartup
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "KopiedCapture"; ValueData: """{app}\KopiedCapture.exe"""; Flags: uninsdeletevalue

[Run]
Filename: "{app}\Kopied.exe"; Description: "Launch Kopied Vault"; Flags: nowait postinstall skipifsilent

[Code]
const
  TASK_CREATE_OR_UPDATE = 6;
  TASK_LOGON_INTERACTIVE_TOKEN = 3;

function XmlEscape(const Value: String): String;
begin
  Result := Value;
  StringChangeEx(Result, '&', '&amp;', True);
  StringChangeEx(Result, '<', '&lt;', True);
  StringChangeEx(Result, '>', '&gt;', True);
  StringChangeEx(Result, '"', '&quot;', True);
  StringChangeEx(Result, '''', '&apos;', True);
end;

function BuildKopiedCaptureTaskXml(const AppDir: String): String;
var
  SafeDir: String;
begin
  SafeDir := XmlEscape(AppDir);
  Result :=
    '<?xml version="1.0" encoding="UTF-16"?>' + #13#10 +
    '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">' + #13#10 +
    '  <RegistrationInfo>' + #13#10 +
    '    <Description>Kopied encrypted clipboard and screenshot background capture daemon</Description>' + #13#10 +
    '  </RegistrationInfo>' + #13#10 +
    '  <Triggers>' + #13#10 +
    '    <LogonTrigger>' + #13#10 +
    '      <Enabled>true</Enabled>' + #13#10 +
    '      <Delay>PT30S</Delay>' + #13#10 +
    '    </LogonTrigger>' + #13#10 +
    '  </Triggers>' + #13#10 +
    '  <Principals>' + #13#10 +
    '    <Principal id="Author">' + #13#10 +
    '      <LogonType>InteractiveToken</LogonType>' + #13#10 +
    '      <RunLevel>LeastPrivilege</RunLevel>' + #13#10 +
    '    </Principal>' + #13#10 +
    '  </Principals>' + #13#10 +
    '  <Settings>' + #13#10 +
    '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>' + #13#10 +
    '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>' + #13#10 +
    '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>' + #13#10 +
    '    <AllowHardTerminate>true</AllowHardTerminate>' + #13#10 +
    '    <StartWhenAvailable>true</StartWhenAvailable>' + #13#10 +
    '    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>' + #13#10 +
    '    <AllowStartOnDemand>true</AllowStartOnDemand>' + #13#10 +
    '    <Enabled>true</Enabled>' + #13#10 +
    '    <Hidden>false</Hidden>' + #13#10 +
    '    <RunOnlyIfIdle>false</RunOnlyIfIdle>' + #13#10 +
    '    <WakeToRun>false</WakeToRun>' + #13#10 +
    '    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>' + #13#10 +
    '    <Priority>7</Priority>' + #13#10 +
    '    <RestartOnFailure>' + #13#10 +
    '      <Interval>PT1M</Interval>' + #13#10 +
    '      <Count>3</Count>' + #13#10 +
    '    </RestartOnFailure>' + #13#10 +
    '  </Settings>' + #13#10 +
    '  <Actions Context="Author">' + #13#10 +
    '    <Exec>' + #13#10 +
    '      <Command>' + SafeDir + '\KopiedCapture.exe</Command>' + #13#10 +
    '      <WorkingDirectory>' + SafeDir + '</WorkingDirectory>' + #13#10 +
    '    </Exec>' + #13#10 +
    '  </Actions>' + #13#10 +
    '</Task>';
end;

function BuildKopiedWatchdogTaskXml(const AppDir: String): String;
var
  SafeDir: String;
begin
  SafeDir := XmlEscape(AppDir);
  Result :=
    '<?xml version="1.0" encoding="UTF-16"?>' + #13#10 +
    '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">' + #13#10 +
    '  <RegistrationInfo>' + #13#10 +
    '    <Description>Kopied capture daemon health watchdog</Description>' + #13#10 +
    '  </RegistrationInfo>' + #13#10 +
    '  <Triggers>' + #13#10 +
    '    <LogonTrigger>' + #13#10 +
    '      <Repetition>' + #13#10 +
    '        <Interval>PT5M</Interval>' + #13#10 +
    '        <StopAtDurationEnd>false</StopAtDurationEnd>' + #13#10 +
    '      </Repetition>' + #13#10 +
    '      <Enabled>true</Enabled>' + #13#10 +
    '      <Delay>PT2M</Delay>' + #13#10 +
    '    </LogonTrigger>' + #13#10 +
    '  </Triggers>' + #13#10 +
    '  <Principals>' + #13#10 +
    '    <Principal id="Author">' + #13#10 +
    '      <LogonType>InteractiveToken</LogonType>' + #13#10 +
    '      <RunLevel>LeastPrivilege</RunLevel>' + #13#10 +
    '    </Principal>' + #13#10 +
    '  </Principals>' + #13#10 +
    '  <Settings>' + #13#10 +
    '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>' + #13#10 +
    '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>' + #13#10 +
    '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>' + #13#10 +
    '    <AllowHardTerminate>true</AllowHardTerminate>' + #13#10 +
    '    <StartWhenAvailable>true</StartWhenAvailable>' + #13#10 +
    '    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>' + #13#10 +
    '    <AllowStartOnDemand>true</AllowStartOnDemand>' + #13#10 +
    '    <Enabled>true</Enabled>' + #13#10 +
    '    <Hidden>false</Hidden>' + #13#10 +
    '    <RunOnlyIfIdle>false</RunOnlyIfIdle>' + #13#10 +
    '    <WakeToRun>false</WakeToRun>' + #13#10 +
    '    <ExecutionTimeLimit>PT2M</ExecutionTimeLimit>' + #13#10 +
    '    <Priority>7</Priority>' + #13#10 +
    '  </Settings>' + #13#10 +
    '  <Actions Context="Author">' + #13#10 +
    '    <Exec>' + #13#10 +
    '      <Command>' + SafeDir + '\KopiedCapture.exe</Command>' + #13#10 +
    '      <Arguments>--watchdog-check</Arguments>' + #13#10 +
    '      <WorkingDirectory>' + SafeDir + '</WorkingDirectory>' + #13#10 +
    '    </Exec>' + #13#10 +
    '  </Actions>' + #13#10 +
    '</Task>';
end;

procedure StopKopiedProcessesAndTasks();
var
  ResultCode: Integer;
begin
  Exec('schtasks.exe', '/End /TN "KopiedWatchdog"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('schtasks.exe', '/Change /TN "KopiedWatchdog" /Disable', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('schtasks.exe', '/End /TN "KopiedCapture"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('schtasks.exe', '/Change /TN "KopiedCapture" /Disable', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('schtasks.exe', '/End /TN "KopiedService"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('schtasks.exe', '/Delete /TN "KopiedService" /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  Exec('taskkill.exe', '/F /IM KopiedCapture.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM Kopied.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(300);
end;

procedure DeleteKopiedScheduledTasks();
var
  TaskService: Variant;
  RootFolder: Variant;
  ResultCode: Integer;
begin
  try
    TaskService := CreateOleObject('Schedule.Service');
    TaskService.Connect();
    RootFolder := TaskService.GetFolder('\');
    try
      RootFolder.DeleteTask('KopiedWatchdog', 0);
    except
    end;
    try
      RootFolder.DeleteTask('KopiedCapture', 0);
    except
    end;
  except
    Exec('schtasks.exe', '/Delete /TN "KopiedWatchdog" /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec('schtasks.exe', '/Delete /TN "KopiedCapture" /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
end;

procedure RegisterKopiedScheduledTasks();
var
  TaskService: Variant;
  RootFolder: Variant;
  CaptureTask: Variant;
  AppDir: String;
  CaptureXml: String;
  WatchdogXml: String;
  ResultCode: Integer;
begin
  AppDir := ExpandConstant('{app}');
  CaptureXml := BuildKopiedCaptureTaskXml(AppDir);
  WatchdogXml := BuildKopiedWatchdogTaskXml(AppDir);

  TaskService := CreateOleObject('Schedule.Service');
  TaskService.Connect();
  RootFolder := TaskService.GetFolder('\');

  CaptureTask := RootFolder.RegisterTask(
    'KopiedCapture',
    CaptureXml,
    TASK_CREATE_OR_UPDATE,
    '',
    '',
    TASK_LOGON_INTERACTIVE_TOKEN
  );

  RootFolder.RegisterTask(
    'KopiedWatchdog',
    WatchdogXml,
    TASK_CREATE_OR_UPDATE,
    '',
    '',
    TASK_LOGON_INTERACTIVE_TOKEN
  );

  try
    CaptureTask.Run(Unassigned);
  except
    Exec('schtasks.exe', '/Run /TN "KopiedCapture"', '', SW_HIDE, ewNoWait, ResultCode);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopKopiedProcessesAndTasks();
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    try
      RegisterKopiedScheduledTasks();
    except
      Log('Failed to register Kopied scheduled tasks via Schedule.Service');
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  VaultDbPath: String;
  DataDir: String;
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    if not UninstallSilent then
    begin
      VaultDbPath := ExpandConstant('{localappdata}\Kopied\vault.db');
      if FileExists(VaultDbPath) then
      begin
        if MsgBox(
          'Do you want to export an encrypted .kopied-pack backup of your Kopied vault before uninstalling?',
          mbConfirmation, MB_YESNO or MB_DEFBUTTON1) = IDYES then
        begin
          Exec(
            ExpandConstant('{app}\Kopied.exe'),
            '--export-backup',
            ExpandConstant('{app}'),
            SW_SHOWNORMAL,
            ewWaitUntilTerminated,
            ResultCode
          );
        end;
      end;
    end;

    StopKopiedProcessesAndTasks();
    DeleteKopiedScheduledTasks();

    DataDir := ExpandConstant('{localappdata}\Kopied');
    if DirExists(DataDir) and (not UninstallSilent) then
    begin
      if MsgBox(
        'Keep your encrypted Kopied vault data in:' + #13#10 + DataDir + #13#10#13#10 +
        'Choose Yes to keep your encrypted vault safe for future reinstalls.' + #13#10 +
        'Choose No to permanently delete all local Kopied vault data.',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON1) = IDNO then
      begin
        DelTree(DataDir, True, True, True);
      end;
    end;
  end;
end;
