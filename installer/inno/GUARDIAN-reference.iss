; SPDX-License-Identifier: Apache-2.0
; User-level, version-specific experimental installer.
#ifndef Bundle
  #error Bundle directory must be specified
#endif
#ifndef Output
  #error Output directory must be specified
#endif
[Setup]
AppId=EVA-GALAXY-ASCENDANT-Experimental
AppName=EVA-GALAXY ASCENDANT Experimental
AppVersion=1.0.0
DefaultDirName={localappdata}\Programs\EVA-GALAXY-ASCENDANT
DefaultGroupName=EVA-GALAXY ASCENDANT
PrivilegesRequired=lowest
OutputDir={#Output}
OutputBaseFilename=EVA-GALAXY-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\EVA-GALAXY.exe
[Tasks]
Name: desktopicon; Description: "Create a desktop shortcut"; Flags: unchecked
[Files]
Source: "{#Bundle}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
[Icons]
Name: "{group}\EVA-GALAXY"; Filename: "{app}\EVA-GALAXY.exe"
Name: "{group}\ECHO-R demonstrator"; Filename: "{app}\EVA-GALAXY.exe"; Parameters: "--echo"
Name: "{group}\Offline receipt review"; Filename: "{app}\EVA-GALAXY.exe"; Parameters: "--review"
Name: "{group}\Legacy identity migration"; Filename: "{app}\EVA-GALAXY.exe"; Parameters: "--migrate"
Name: "{userdesktop}\EVA-GALAXY"; Filename: "{app}\EVA-GALAXY.exe"; Tasks: desktopicon
