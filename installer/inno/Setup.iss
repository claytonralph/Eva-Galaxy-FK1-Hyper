; SPDX-License-Identifier: Apache-2.0
; Adapted from the public GUARDIAN setup-v1.iss. Installs the existing managed desktop only.
#ifndef Bundle
  #error Bundle directory must be specified
#endif
#ifndef Output
  #error Output directory must be specified
#endif
[Setup]
AppId=VTM-Labs-Eva-Galaxy-Fk1-Hyper-Managed-Desktop
AppName=Eva-Galaxy Fk1-Hyper
AppVersion=1.0.0
AppPublisher=VTM Labs
AppPublisherURL=https://vtmlabs.top/
DefaultDirName={autopf}\VTM Labs\Eva-Galaxy Fk1-Hyper
DefaultGroupName=Eva-Galaxy Fk1-Hyper
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#Output}
OutputBaseFilename=Eva-Galaxy-Fk1-Hyper-1.0-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes
DisableDirPage=yes
UninstallDisplayIcon={app}\EVA-HYPERVELOCITY.exe
SetupIconFile=fk1-hyper.ico
InfoBeforeFile=INSTALLATION.txt
LicenseFile={#Bundle}\LICENSE
CloseApplications=yes
RestartApplications=no
[Tasks]
Name: desktopicon; Description: "Create a desktop shortcut"; Flags: unchecked
[Files]
Source: "{#Bundle}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
[Icons]
Name: "{group}\Eva-Galaxy Fk1-Hyper"; Filename: "{app}\EVA-HYPERVELOCITY.exe"; WorkingDir: "{app}"
Name: "{commondesktop}\Eva-Galaxy Fk1-Hyper"; Filename: "{app}\EVA-HYPERVELOCITY.exe"; WorkingDir: "{app}"; Tasks: desktopicon
