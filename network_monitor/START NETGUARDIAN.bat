@echo off
setlocal DisableDelayedExpansion
title NetGuardian - Start
pushd "%~dp0" || (
    echo Cannot open the project folder.
    pause
    exit /b 1
)
set "NG_ROOT=%CD%"
if not exist "start_scanner.bat" goto missing
if not exist "start_dashboard.bat" goto missing
if not exist ".venv\Scripts\python.exe" goto setup

echo Starting NetGuardian...
echo Approve the Windows administrator prompt for the scanner.
echo In the scanner window, press Y only if you are authorized to monitor this network.
echo.

powershell.exe -NoLogo -NoProfile -Command "$ErrorActionPreference='Stop'; function Test-DashboardPort { $c=New-Object Net.Sockets.TcpClient; try { $c.Connect('127.0.0.1',5000); return $true } catch { return $false } finally { $c.Dispose() } }; if (Test-DashboardPort) { Write-Host 'Port 5000 is already in use. Close any previous NetGuardian dashboard or demo before starting again.' -ForegroundColor Yellow; exit 2 }; $q=[string][char]34; $cmd=Join-Path $env:SystemRoot 'System32\cmd.exe'; $scanner=Join-Path $env:NG_ROOT 'start_scanner.bat'; $dashboard=Join-Path $env:NG_ROOT 'start_dashboard.bat'; try { Start-Process -FilePath $cmd -ArgumentList ('/d /s /c '+$q+$q+$scanner+$q+$q) -WorkingDirectory $env:NG_ROOT -Verb RunAs -ErrorAction Stop } catch { Write-Host ('Scanner was not started: '+$_.Exception.Message) -ForegroundColor Yellow; exit 3 }; try { Start-Process -FilePath $cmd -ArgumentList ('/d /s /c '+$q+$q+$dashboard+$q+$q) -WorkingDirectory $env:NG_ROOT -ErrorAction Stop } catch { Write-Host ('Dashboard was not started: '+$_.Exception.Message) -ForegroundColor Red; Write-Host 'Close the scanner window before trying again.'; exit 4 }; Write-Host 'Waiting for the local dashboard...'; $until=(Get-Date).AddSeconds(45); do { if (Test-DashboardPort) { Start-Process 'http://127.0.0.1:5000'; exit 0 }; Start-Sleep -Milliseconds 500 } while ((Get-Date) -lt $until); Write-Host 'Dashboard did not respond within 45 seconds. Check the dashboard terminal for errors, then close both windows before retrying.' -ForegroundColor Yellow; exit 5"
if errorlevel 1 goto failed
popd
exit /b 0

:missing
echo Put this file inside the NetGuardian_2.0 folder next to start_scanner.bat and start_dashboard.bat.
goto failed

:setup
echo First-time setup required. Double-click setup.bat and wait for it to finish.
echo Then double-click this launcher again.
goto failed

:failed
echo.
pause
popd
exit /b 1
