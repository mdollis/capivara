; Instalador do Capivara para Windows (Inno Setup 6).
; Compilado pelo GitHub Actions: iscc /DAppVersion=1.0 /DSourceExe=...\Capivara.exe /O<saida> Capivara.iss

#ifndef AppVersion
  #define AppVersion "0.0"
#endif
#ifndef SourceExe
  #define SourceExe "..\..\out\Capivara.exe"
#endif

[Setup]
AppId={{7E2B9C4A-5D1F-4C3B-9A8E-CA41BA2A0001}
AppName=Capivara
AppVersion={#AppVersion}
AppVerName=Capivara {#AppVersion}
AppPublisher=Avni
AppPublisherURL=https://avni.com.br
AppSupportURL=https://github.com/mdollis/capivara
AppUpdatesURL=https://github.com/mdollis/capivara/releases
DefaultDirName={localappdata}\Programs\Capivara
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=lowest
OutputBaseFilename=Capivara-Setup
SetupIconFile=..\Capivara\Assets\capivara.ico
UninstallDisplayIcon={app}\Capivara.exe
UninstallDisplayName=Capivara
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
RestartApplications=no
VersionInfoCompany=Avni
VersionInfoDescription=Instalador do Capivara

[Languages]
Name: "pt"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Capivara"; Filename: "{app}\Capivara.exe"
Name: "{autodesktop}\Capivara"; Filename: "{app}\Capivara.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Capivara.exe"; Description: "{cm:LaunchProgram,Capivara}"; Flags: nowait postinstall skipifsilent
