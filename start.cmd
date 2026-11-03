@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo First complete the setup steps in README.md.
  pause
  exit /b 1
)
echo AI PhishGuard - http://127.0.0.1:5000
echo Keep this window open while using the app and extension.
".venv\Scripts\python.exe" run.py
if errorlevel 1 pause
