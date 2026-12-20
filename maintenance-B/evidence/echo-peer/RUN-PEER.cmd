@echo off
setlocal
cd /d "%~dp0"
set "base=echo-peer-run-%RANDOM%-%RANDOM%"
mkdir "%base%" || goto fail
evagalaxy.exe echo-local -peer-exchange -out "%base%\session" || goto fail
for %%v in (epoch-receipts server-epoch-receipts) do (
  echo-receipt-review.exe "%base%\session\trusted-sample-pins.json" "%base%\session\%%v.json" > "%base%\%%v-review.json" || goto fail
  type "%base%\%%v-review.json"
)
echo Evidence saved in %base%
pause
exit /b 0
:fail
echo Laboratory execution failed.
pause
exit /b 1
