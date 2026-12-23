@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (echo Run setup.bat first.& pause & exit /b 1)
echo Only monitor a network you own or are explicitly authorized to monitor.
choice /M "Do you have authorization to monitor the local network"
if errorlevel 2 exit /b 1
.venv\Scripts\python.exe scanner\main.py
pause
