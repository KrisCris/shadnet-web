@echo off
title shadNet web frontend
cd /d "%~dp0"
if not exist "webui.cfg" (
    echo webui.cfg is missing. Copy webui.cfg.example to webui.cfg and edit it.
    pause
    exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
    echo Python environment missing. Run setup.bat first.
    pause
    exit /b 1
)
".venv\Scripts\python.exe" app.py
if errorlevel 1 (
    echo.
    echo The site exited with an error. Press any key to close.
    pause >nul
)
