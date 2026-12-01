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
AppPublisherURL=https://github.com/artapa-labs/GhostDPI
AppSupportURL=https://github.com/artapa-labs/GhostDPI/issues
AppUpdatesURL=https://github.com/artapa-labs/GhostDPI/releases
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
; The logo (assets\logo.svg, drawn by scripts\make-logo.ps1). Setup picks the image that best fits
; its area at the current DPI.
SetupIconFile=app\ghostdpi.ico
UninstallDisplayIcon={app}\app\ghostdpi.ico
WizardImageFile=assets\setup-side-202.png,assets\setup-side-336.png,assets\setup-side-430.png,assets\setup-side-534.png
WizardSmallImageFile=assets\setup-small-58.png,assets\setup-small-77.png,assets\setup-small-97.png,assets\setup-small-116.png,assets\setup-small-159.png

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "tr"; MessagesFile: "compiler:Languages\Turkish.isl"

; Berk's wording of 2026-11-30: titles end with a full stop (three dots while something runs),
; no grey subtitle under them, and buttons are named in quotes.
[Messages]
en.SetupAppTitle=Setup
en.SetupWindowTitle=%1 | Setup
en.UninstallAppTitle=Uninstall
en.UninstallAppFullTitle=%1 | Uninstall
en.WizardSelectTasks=Select additional tasks.
en.SelectTasksDesc=
en.SelectTasksLabel2=Select the additional tasks you want Setup to perform while installing [name], then click 'Next'.
en.WizardReady=Ready to install.
en.ReadyLabel1=
en.ReadyLabel2a=Click 'Install' to start the installation, or click 'Back' to review or change the settings.
en.ReadyLabel2b=Click 'Install' to start the installation.
en.WizardPreparing=Preparing to install...
en.PreparingDesc=
en.WizardInstalling=Installing...
en.InstallingLabel=
en.FinishedHeadingLabel=Completing the [name] setup...
en.ClickFinish=Click 'Finish' to exit Setup.
tr.SetupAppTitle=Kurulum
tr.SetupWindowTitle=%1 | Kurulum
tr.UninstallAppTitle=Kaldırma
tr.UninstallAppFullTitle=%1 | Kaldırma
tr.WizardSelectTasks=Ek işlemleri seçin.
tr.SelectTasksDesc=
tr.SelectTasksLabel2=[name] kurulumu sırasında yapılmasını istediğiniz ek işlemleri seçin ve 'Sonraki' butonuna tıklayın.
tr.WizardReady=Kurulmaya hazır.
tr.ReadyLabel1=
tr.ReadyLabel2a=Kuruluma başlamak için 'Kur' butonuna, ayarları gözden geçirip değiştirmek için 'Önceki' butonuna tıklayın.
tr.ReadyLabel2b=Kuruluma başlamak için 'Kur' butonuna tıklayın.
tr.WizardPreparing=Kuruluma hazırlanılıyor...
tr.PreparingDesc=
tr.WizardInstalling=Kuruluyor...
tr.InstallingLabel=
tr.FinishedHeadingLabel=[name] kurulumu tamamlanıyor...
tr.ClickFinish=Kurulum yardımcısından çıkmak için 'Bitti' butonuna tıklayın.

[CustomMessages]
en.ManualName=GhostDPI Manual
tr.ManualName=GhostDPI Manuel
en.TrayName=GhostDPI Tray
tr.TrayName=GhostDPI Tepsi
en.DesktopIcon=Create a desktop shortcut.
tr.DesktopIcon=Masaüstü simgesi oluşturulsun.
en.StartAfter=Open GhostDPI to measure and install the service.
tr.StartAfter=Ölçüm ve hizmet kurulumu için GhostDPI'ı aç.

[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopIcon}"; Flags: unchecked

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
Source: "app\ghostdpi.ico"; DestDir: "{app}\app"; Flags: ignoreversion
Source: "GhostDPI.cmd"; DestDir: "{app}"; Flags: ignoreversion
Source: "GhostDPI-Manual.cmd"; DestDir: "{app}"; Flags: ignoreversion
Source: "GhostDPI-Tray.cmd"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "licenses\LICENSE-windivert.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion

[Icons]
; The same names as the panel's own shortcuts, so the panel does not offer them again.
Name: "{group}\GhostDPI"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\app\panel.ps1"""; WorkingDir: "{app}"; IconFilename: "{app}\app\ghostdpi.ico"
Name: "{group}\{cm:ManualName}"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\app\panel.ps1"" -Manual"; WorkingDir: "{app}"; IconFilename: "{app}\app\ghostdpi.ico"
Name: "{group}\{cm:TrayName}"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\app\tray.ps1"""; WorkingDir: "{app}"; IconFilename: "{app}\app\ghostdpi.ico"; Flags: runminimized
Name: "{autodesktop}\GhostDPI"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\app\panel.ps1"""; WorkingDir: "{app}"; IconFilename: "{app}\app\ghostdpi.ico"; Tasks: desktopicon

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
