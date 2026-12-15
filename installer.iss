[Setup]
AppName=SecureLens
AppVersion=0.3.0
DefaultDirName={localappdata}\Programs\SecureLens
DefaultGroupName=SecureLens
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
OutputDir=.
OutputBaseFilename=SecureLens-Windows-x64
Compression=lzma
SolidCompression=yes
UninstallDisplayIcon={app}\SecureLens.exe
[Files]
Source: "dist\SecureLens\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
[Icons]
Name: "{group}\SecureLens"; Filename: "{app}\SecureLens.exe"
