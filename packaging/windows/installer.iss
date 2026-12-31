; Installs for the current user only, so it needs no administrator. See package.ps1.
#define HostName "io.github.holtsoftware.passwordmanager"

[Setup]
AppId={{8D5B7C0E-52F1-4B0B-9C53-6E0D9D0C7A41}
AppName=Password Manager
AppVersion={#Version}
AppPublisher=holtsoftware
AppPublisherURL=https://github.com/holtsoftware/PasswordManager
DefaultDirName={localappdata}\Programs\PasswordManager
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
OutputBaseFilename=PasswordManager-{#Version}-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\..\app\data\passwordmanager.ico
UninstallDisplayIcon={app}\passwordmanager.exe

[InstallDelete]
; Files that an older version had and this one doesn't
Type: filesandordirs; Name: "{app}\qml"

[Files]
Source: "{#Stage}\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{autoprograms}\Password Manager"; Filename: "{app}\passwordmanager.exe"

[Registry]
; Lets our browser extension start passwordmanager-browser.exe
Root: HKCU; Subkey: "Software\Google\Chrome\NativeMessagingHosts\{#HostName}"; ValueType: string; ValueData: "{app}\browser-chromium.json"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Microsoft\Edge\NativeMessagingHosts\{#HostName}"; ValueType: string; ValueData: "{app}\browser-chromium.json"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Chromium\NativeMessagingHosts\{#HostName}"; ValueType: string; ValueData: "{app}\browser-chromium.json"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Mozilla\NativeMessagingHosts\{#HostName}"; ValueType: string; ValueData: "{app}\browser-firefox.json"; Flags: uninsdeletekey

[Run]
Filename: "{app}\passwordmanager.exe"; Description: "Start Password Manager"; Flags: nowait postinstall skipifsilent

[Messages]
; Uninstalling never deletes vaults
ConfirmUninstall=Uninstall %1? Your vaults stay on this computer.
