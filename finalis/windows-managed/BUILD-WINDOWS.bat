@echo off
setlocal
cd /d "%~dp0\..\.."
set "PYTHONDONTWRITEBYTECODE=1"
set "ROOT=%CD%"
set "OUT=%ROOT%\..\WINDOWS-BUILD-%RANDOM%-%RANDOM%"
mkdir "%OUT%" || goto fail
echo Eva-Galaxy Fk1-Hyper 1.0 - private native application build
echo This builds the desktop and Setup.exe; it does not install privileged services.
echo Requires installed native x64 Python 3.13.17 with Tk, and Internet access for pinned build inputs.
py -3.13 -B -c "import sys,platform,tkinter; assert sys.version_info[:3]==(3,13,17) and platform.machine().lower() in ('amd64','x86_64')" > "%OUT%\build.log" 2>&1
if errorlevel 1 goto fail
py -3.13 -B verify_package.py >> "%OUT%\build.log" 2>&1
if errorlevel 1 goto fail
echo Acquiring and verifying pinned native build inputs...
py -3.13 -B release-tools\acquire_native_inputs.py "%OUT%\inputs" >> "%OUT%\build.log" 2>&1
if errorlevel 1 goto fail
echo Building native desktop and graphical Setup.exe...
"%OUT%\inputs\venv\Scripts\python.exe" -B release-tools\build_native_desktop.py "%OUT%\application" --go "%OUT%\inputs\go\bin\go.exe" --dependency-provenance "%OUT%\inputs\provenance.json" --windows-broker >> "%OUT%\build.log" 2>&1
if errorlevel 1 goto fail
if not exist "%OUT%\application\Setup.exe" goto fail
echo BUILD COMPLETED - private unsigned native candidate, not public acceptance.
echo %OUT%\application\Setup.exe
echo Separately reviewed signer and durability deployment still required.
explorer "%OUT%\application"
pause
exit /b 0
:fail
echo BUILD FAILED. No successful build or qualification claimed.
if exist "%OUT%\build.log" type "%OUT%\build.log"
echo Output and logs: %OUT%
pause
exit /b 1
