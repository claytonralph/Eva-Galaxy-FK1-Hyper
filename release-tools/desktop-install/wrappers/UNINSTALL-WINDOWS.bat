@echo off
setlocal
cd /d "%~dp0"
set "DEST=%LOCALAPPDATA%\EVA-HYPERVELOCITY-1.0"
echo Close the application and all signer processes before proceeding.
choice /C YN /M "Remove only the exact verified installed application"
if errorlevel 2 exit /b 2
hv-install.exe uninstall payload.zip "%DEST%"
exit /b %ERRORLEVEL%
