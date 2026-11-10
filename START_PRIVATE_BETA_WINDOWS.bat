@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\waitress-serve.exe" (
 echo Run INSTALL_WINDOWS.bat first.
 pause
 exit /b 1
)
".venv\Scripts\python.exe" tools\doctor.py
if errorlevel 1 (echo Configuration not ready. & pause & exit /b 1)
echo Starting SpamShield bound ONLY to 127.0.0.1:5000
".venv\Scripts\waitress-serve.exe" --listen=127.0.0.1:5000 --threads=4 app:app
pause
