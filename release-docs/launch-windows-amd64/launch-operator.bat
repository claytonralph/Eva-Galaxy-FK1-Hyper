@echo off
cd /d "%~dp0"
python -B python\hvoperator.py --binary hypervelocity.exe --signer eva-signerd.exe
