@echo off
title shadNet web frontend - setup
cd /d "%~dp0"
echo Creating the Python environment...
python -m venv .venv || goto :fail
".venv\Scripts\python.exe" -m pip install --upgrade pip >nul
".venv\Scripts\python.exe" -m pip install flask waitress || goto :fail
if not exist "webui.cfg" copy "webui.cfg.example" "webui.cfg" >nul
echo.
echo Done. Edit webui.cfg (especially DatabasePath), then run run.bat.
pause
exit /b 0
:fail
echo.
echo Setup failed. Make sure Python 3 is installed and on PATH.
pause
exit /b 1
