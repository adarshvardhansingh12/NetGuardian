# One-click start (Windows)

1. Extract the ZIP. Keep all project files together.
2. Install Python 3.12 and Npcap if not already installed. Run setup.bat once.
3. Close any previous NetGuardian scanner, dashboard or offline demo windows.
4. Double-click START NETGUARDIAN.bat normally. Approve the Windows UAC
   prompt and press Y in the scanner window only on an authorized network.
5. The local dashboard opens in your default browser when ready.
   Login: admin; use the existing password printed in the dashboard terminal
   or saved locally in data/dashboard_password.txt.
6. Keep the scanner and dashboard windows running. To stop monitoring, press
   Ctrl+C in each window and close them.
7. If port 5000 is already in use, close the previous dashboard/demo (or
   resolve the conflicting local service) before launching again.

Already installed the latest Attack Intelligence update? Copy only
START NETGUARDIAN.bat into your installed NetGuardian_2.0 folder next to
start_scanner.bat and start_dashboard.bat. Do not replace your .venv or data.

The launcher does not change the monitoring engine, authentication, reports,
database, notifications, or settings. It does not install drivers, bypass UAC,
or launch at Windows startup. The existing network authorization prompt remains.
The launcher was inspected and packaged on Linux; Windows execution is not
verified here.
