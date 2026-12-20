@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 goto python
py -3 -B qualify.py %*
set RC=%ERRORLEVEL%
goto done
:python
where python >nul 2>nul
if errorlevel 1 (
  echo BLOCKED: install Python 3.13 or a compatible Python 3 with Tk first.
  pause
  exit /b 2
)
python -B qualify.py %*
set RC=%ERRORLEVEL%
:done
echo Qualification exit code: %RC% ^(0 executed scope pass, 1 fail, 2 incomplete^)
pause
exit /b %RC%
