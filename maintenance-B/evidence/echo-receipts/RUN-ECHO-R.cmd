@echo off
setlocal
cd /d "%~dp0"
set "base=echo-r-run-%RANDOM%-%RANDOM%"
mkdir "%base%" || goto fail
evagalaxy.exe echo-local -out "%base%\session" || goto fail
echo-receipt-review.exe "%base%\session\trusted-sample-pins.json" "%base%\session\epoch-receipts.json" > "%base%\review.json" || goto fail
type "%base%\review.json"
echo Evidence saved in %base%
pause
exit /b 0
:fail
echo Laboratory execution failed.
pause
exit /b 1
