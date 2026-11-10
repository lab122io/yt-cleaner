@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>&1
if errorlevel 1 (
 echo Python not found. Install Python 3.12 and ensure python.exe is on PATH.
 pause
 exit /b 1
)
if not exist ".venv\Scripts\python.exe" python -m venv .venv
if errorlevel 1 exit /b 1
".venv\Scripts\python.exe" -m pip install --upgrade pip
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (echo Installation failed & pause & exit /b 1)
if not exist .env copy .env.example .env
".venv\Scripts\python.exe" tools\doctor.py
if errorlevel 1 echo Configure .env then rerun this check.
echo Next: START_PRIVATE_BETA_WINDOWS.bat
pause
