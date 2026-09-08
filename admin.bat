@echo off
cd /d "%~dp0"
".venv\Scripts\python.exe" admin_cli.py %*
if "%~1"=="" pause
