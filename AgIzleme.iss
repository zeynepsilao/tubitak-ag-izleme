[Setup]
AppId=ZeynepSilao.AgIzleme
AppName=Ag Izleme
AppVersion=0.1.0
DefaultDirName={localappdata}\Programs\AgIzleme
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
OutputDir=dist
OutputBaseFilename=AgIzleme_Setup
Compression=lzma2
SolidCompression=yes
UninstallDisplayIcon={app}\AgIzleme.exe

[Files]
Source: "dist\AgIzleme\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{userdesktop}\Ag Izleme"; Filename: "{app}\AgIzleme.exe"
Name: "{userprograms}\Ag Izleme"; Filename: "{app}\AgIzleme.exe"

[Code]
function InitializeSetup(): Boolean;
begin
  Result := FileExists(ExpandConstant('{sysnative}\Npcap\wpcap.dll')) and FileExists(ExpandConstant('{sysnative}\Npcap\Packet.dll'));
  if not Result then
    MsgBox('Npcap x64 gerekli. Once Npcap kurun, sonra kurulumu tekrar baslatin.', mbError, MB_OK);
end;
