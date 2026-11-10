@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (echo Run INSTALL_WINDOWS.bat & pause & exit /b 1)
".venv\Scripts\python.exe" -m unittest discover -s tests -v
".venv\Scripts\python.exe" -m compileall -q .
".venv\Scripts\python.exe" tools\smoke_test.py
pause
