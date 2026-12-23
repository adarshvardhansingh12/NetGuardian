@echo off
cd /d "%~dp0"
py -3.12 -m venv .venv
if errorlevel 1 (echo Install Python 3.12 first.& pause & exit /b 1)
.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 (echo Dependency installation failed. Check internet and Python version.& pause & exit /b 1)
echo Setup complete. Run start_demo.bat for an offline presentation.
pause
