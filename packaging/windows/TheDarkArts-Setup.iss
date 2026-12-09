; Arcane Studios — The Dark Arts Windows x64 Installer (Inno Setup 6)
; Supports Standard Install or Optional Encrypted Sanctuary Drive Setup.

#define MyAppName "The Dark Arts"
#define MyAppVersion "0.1.0"
#define MyAppPublisher "Arcane Studios"
#define MyAppURL "https://darkartscrypto.com"
#define MyAppExeName "the-dark-arts.exe"

[Setup]
AppId={{8D6B2A1E-9C4F-4E3A-B18F-7A1E5C0F4D92}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL=https://darkarts.exchange
DefaultDirName={localappdata}\ArcaneStudios\TheDarkArts
DefaultGroupName={#MyAppName}
PrivilegesRequired=lowest
OutputDir=..\..\dist\windows
OutputBaseFilename=TheDarkArts-Setup-x64-v{#MyAppVersion}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional icons:"
Name: "encrypteddrive"; Description: "Launch Encrypted Drive Setup wizard on first run (Recommended)"; GroupDescription: "Privacy Storage:"

[Files]
Source: "..\..\target\release\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\mechanics.json"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent
