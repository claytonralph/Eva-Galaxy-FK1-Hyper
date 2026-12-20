@echo off
setlocal
cd /d "%~dp0"
set "OUT=echo-run-%RANDOM%-%RANDOM%"
evagalaxy.exe echo-local -out "%OUT%"
if errorlevel 1 goto failed
echo-review.exe "%OUT%\trusted-sample-pins.json" "%OUT%\confirmed-observations.json" > "%OUT%\review.json"
if errorlevel 1 goto failed
type "%OUT%\review.json"
echo.
echo Saved evidence: %OUT%
pause
exit /b 0
:failed
echo ECHO-R laboratory run failed. No success claim.
pause
exit /b 1
