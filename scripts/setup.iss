; GhostDPI setup (Inno Setup 7). Installs the release files into C:\Program Files\GhostDPI with
; the same layout as the panel's Install / Repair, adds Start Menu shortcuts (desktop on request)
; and an entry in Windows' installed apps, then opens the panel to measure and install the service.
; Run silently by the panel's update ([7] or -Update), it restarts the service with the saved
; settings instead. scripts\package.ps1 compiles it with /DAppVersion=x.y.z.
; Copyright (c) 2026 Artapa. MIT License (LICENSE).

#ifndef AppVersion
  #error AppVersion is not defined: build the setup with scripts\package.ps1
#endif

[Setup]
AppId={{F8C31947-8FF3-460F-83FA-78DD52ACD0E5}
AppName=GhostDPI
AppVersion={#AppVersion}
AppPublisher=Artapa
AppPublisherURL=https://github.com/ArtapaDev/GhostDPI
AppSupportURL=https://github.com/ArtapaDev/GhostDPI/issues
AppUpdatesURL=https://github.com/ArtapaDev/GhostDPI/releases
AppCopyright=Copyright (c) 2026 Artapa
VersionInfoVersion={#AppVersion}
VersionInfoCompany=Artapa
VersionInfoDescription=GhostDPI setup
VersionInfoProductName=GhostDPI
SetupArchitecture=x64
MinVersion=10.0
PrivilegesRequired=admin
; The panel expects this folder, so the user cannot change it.
DefaultDirName={autopf}\GhostDPI
DisableDirPage=yes
DefaultGroupName=GhostDPI
DisableProgramGroupPage=yes
ShowLanguageDialog=no
LanguageDetectionMethod=uilanguage
WizardStyle=modern
; PrepareToInstall stops the engine itself.
CloseApplications=no
; [InstallDelete] removes the per-user desktop shortcut that older panels created.
UsedUserAreasWarning=no
SourceDir=..
OutputBaseFilename=GhostDPI-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
UninstallDisplayName=GhostDPI

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "tr"; MessagesFile: "compiler:Languages\Turkish.isl"

[CustomMessages]
en.ManualName=GhostDPI Manual
tr.ManualName=GhostDPI Manuel
en.TrayName=GhostDPI Tray
tr.TrayName=GhostDPI Tepsi
en.StartAfter=Open GhostDPI to measure and install the service
tr.StartAfter=Ölçüm ve hizmet kurulumu için GhostDPI'yi aç

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[InstallDelete]
; Files of earlier layouts (the panel's Remove-OldEngineFiles list).
Type: files; Name: "{app}\goodbyedpi.exe"
Type: files; Name: "{app}\ghostdpi.log"
Type: files; Name: "{app}\GhostDPI.ps1"
Type: files; Name: "{app}\GhostDPI-Tray.ps1"
Type: files; Name: "{app}\lang.json"
Type: files; Name: "{app}\GhostDPI-Manuel.cmd"
Type: files; Name: "{app}\GhostDPI-Tepsi.cmd"
Type: files; Name: "{app}\GhostDPI-Tepsi.ps1"
; An older panel's own desktop shortcut; the setup puts one on the shared desktop instead.
Type: files; Name: "{userdesktop}\GhostDPI.lnk"; Tasks: desktopicon

[Files]
; Engine files sit at the top of the folder, as the panel's own install puts them.
Source: "bin\ghostdpi-engine.exe"; DestDir: "{app}"; Flags: ignoreversion
; WinDivert keeps the version check, so an unchanged driver is not replaced while it is loaded.
Source: "bin\WinDivert.dll"; DestDir: "{app}"
Source: "bin\WinDivert64.sys"; DestDir: "{app}"
Source: "app\panel.ps1"; DestDir: "{app}\app"; Flags: ignoreversion
Source: "app\tray.ps1"; DestDir: "{app}\app"; Flags: ignoreversion
Source: "app\lang.json"; DestDir: "{app}\app"; Flags: ignoreversion
Source: "GhostDPI.cmd"; DestDir: "{app}"; Flags: ignoreversion
Source: "GhostDPI-Manual.cmd"; DestDir: "{app}"; Flags: ignoreversion
Source: "GhostDPI-Tray.cmd"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "licenses\LICENSE-windivert.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion

[Icons]
; The same names as the panel's own shortcuts, so the panel does not offer them again.
Name: "{group}\GhostDPI"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\app\panel.ps1"""; WorkingDir: "{app}"
Name: "{group}\{cm:ManualName}"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\app\panel.ps1"" -Manual"; WorkingDir: "{app}"
Name: "{group}\{cm:TrayName}"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\app\tray.ps1"""; WorkingDir: "{app}"; Flags: runminimized
Name: "{autodesktop}\GhostDPI"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\app\panel.ps1"""; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
; Update or reinstall over an installed service: start it again with the saved settings.
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\app\panel.ps1"" -ApplyUpdate"; Flags: runhidden waituntilterminated; Check: ServiceExisted
; First install: the panel asks for consent, measures and installs the service.
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\app\panel.ps1"" -Install -Lang {language}"; Description: "{cm:StartAfter}"; Flags: postinstall skipifsilent nowait; Check: not ServiceExisted

[UninstallRun]
; Stops and removes the service, the driver service and the shortcuts before the files go.
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\app\panel.ps1"" -Uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "GhostDPICleanup"

[UninstallDelete]
; Settings, site lists and the log written at run time.
Type: filesandordirs; Name: "{app}"

[Code]
var
  HadService: Boolean;

function ServiceExisted: Boolean;
begin
  Result := HadService;
end;

// Stops the engine before any file is replaced, so an update never meets a locked file. Refuses
// any folder but Program Files\GhostDPI (a /DIR switch): the panel only works there, and the
// uninstaller deletes the whole folder.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{autopf}\GhostDPI')) <> 0 then
  begin
    Result := ExpandConstant('{autopf}\GhostDPI') + ' only.';
    Exit;
  end;
  HadService := RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\GhostDPI');
  Exec(ExpandConstant('{sys}\net.exe'), 'stop GhostDPI', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM ghostdpi-engine.exe', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop WinDivert', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := '';
end;
