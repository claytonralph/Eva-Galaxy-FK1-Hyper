@echo off
setlocal
cd /d "%~dp0"
set "DEST=%LOCALAPPDATA%\EVA-HYPERVELOCITY-1.0"
echo Private experimental candidate only. No production or confidential data.
echo Installation does not elevate privileges. Strict protected operation still requires an elevated NTFS environment.
echo Destination: "%DEST%"
choice /C YN /M "Install the verified application into a new directory"
if errorlevel 2 exit /b 2
hv-install.exe install payload.zip "%DEST%"
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (echo Installation refused or incomplete. No automatic deletion.& exit /b %RC%)
echo Application: "%DEST%\EVA-HYPERVELOCITY\EVA-HYPERVELOCITY.exe"
echo Keep all credentials and stores OUTSIDE the installation directory.
exit /b 0
