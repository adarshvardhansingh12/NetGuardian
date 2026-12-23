# NetGuardian — consolidated Weeks 2–8 update

This archive is an **overlay patch** for the existing NetGuardian 2.0 folder (including the earlier identity fix). It does not contain the live database, settings, virtual environment, or any secrets. The original project remains required.

## Install on Windows
1. Stop scanner and dashboard with Ctrl+C. Back up the complete existing project folder, especially `data` (contains database, settings and dashboard credentials). Keep the backup private.
2. Extract this archive and copy its contents (including `scanner`, `dashboard`, `tests`) into the existing NetGuardian_2.0 folder, merging folders and replacing matching files. Do not delete `data` or `.venv`.
3. In the project folder run `.\.venv\Scripts\python.exe -m pip install -r requirements.txt` (adds Zeroconf and Flask-Sock). If that fails, do not start the updated code until dependencies are installed. No need to recreate the virtual environment.
4. Run `cmd.exe /c .\run_tests.bat` and check the results. Then start the scanner as Administrator using `cmd.exe /c .\start_scanner.bat`, start dashboard in a separate terminal using `cmd.exe /c .\start_dashboard.bat`, and open http://127.0.0.1:5000. Hard-refresh with Ctrl+F5. The database schema migrates automatically, retaining existing records and trust status.

## Week 2: mDNS
The scanner browses common DNS-SD service types in a background thread on the selected local IPv4 subnet. The dashboard shows the number of advertised hostnames and uses those names for freshly observed devices. DNS and NetBIOS remain fallbacks. Look for `[mDNS]` in the terminal and `mDNS: ... advertised names` at the top of the dashboard. Zero names is possible if clients do not advertise mDNS or the network filters multicast. For a controlled test, enable an existing local mDNS-advertised service (e.g. printer/Chromecast) on a device you own. The actual device name should appear if it advertises a supported service. mDNS names are self-reported, not verified identities.

## Week 3: DHCP fingerprinting
The scanner reads DHCP REQUEST option 55 (ordered parameter request list) and option 60 (vendor class), when available, and associates the fingerprint with the Ethernet source / BOOTP client hardware address. It stores a compact signature and vendor class in SQLite only for discovered devices. It does not retain raw packets, client IDs, or application payloads. A fingerprint is not proof of OS or model. Look for `[DHCP] Recorded request fingerprint` and the dashboard's DHCP fingerprint count / device identity subtitle. Reconnect Wi-Fi on a phone you own while the scanner runs, and use the network; the scanner must actually see that client's DHCP request. Switched Wi-Fi may hide other devices' requests. A zero count does not prove failure; a controlled local test with Scapy is included. To test your own PC's DHCP renewal, use `ipconfig /renew` only when safe to interrupt connectivity; avoid doing this while screen-sharing. No spoofing or attack traffic is required.

## Week 4 and 5
Existing traffic features and ML are preserved. Week 4 documentation should now distinguish application content (not stored) from selected DHCP protocol metadata (parsed for identification). Week 5 Isolation Forest training and scoring have already been demonstrated on the user's network.

## Week 6
Live QUIET_HOURS alerts were observed earlier. Restore quiet start=1, quiet end=5, interval=30 if desired and restart scanner. This update does not change the detector thresholds.

## Week 7: WebSockets
Authenticated Flask-Sock endpoint `/ws/telemetry` sends an update signal when the scanner heartbeat changes. The browser then fetches the latest authenticated API snapshot. This is WebSocket-triggered refresh, not full packet streaming over WebSocket. HTTP polling remains as a fallback. Check `WebSocket: connected` at the top. Open browser developer tools (F12 > Network > WS), refresh, select `telemetry`, inspect Messages/Frames for `type: telemetry` as the scanner runs. If it reports disconnected, check that Flask-Sock installed, use the local URL, log in again and inspect the browser console. Only same-origin localhost connections are accepted. Manual-only refresh disables automatic refresh even if the socket is connected.

## Week 8: external notifications
Use a private Discord channel and your own authorized Gmail account. Set up a Discord webhook (channel/server integration settings) and a Gmail app password (Google Account 2-Step Verification required; availability depends on account policy). Official docs: https://support.google.com/accounts/answer/185833 . Never send these credentials to ChatGPT, paste them into Plane, or include them in screenshots or submission ZIPs.

Run `cmd.exe /c .\configure_notifications.bat` from the project folder. Enter the webhook, email address, app password and recipient locally. Press Enter to keep existing values; enter `-` to clear a field. Default email and Discord minimum severity is medium; use critical for critical-only email policy, but the current detector emits advisory alerts up to medium, so critical-only delivery requires a future critical rule. The configuration tool sends an explicitly labeled synthetic connectivity test to each configured destination, regardless of thresholds. Check actual receipt and the command output. Then use normal monitoring and verify a subsequent eligible real alert is delivered. Restart scanner if needed. The scanner delivers asynchronously through a bounded queue and sends only alert type/severity, not raw IP/MAC details. Local alerts persist even if external delivery fails. Demo mode disables external live notifications.

Secrets are stored locally in `data/notifications.json`; keep this private and exclude the entire data folder from uploads. Delete it or clear settings to disable stored credentials; remove any corresponding environment variables if used. Revoke app passwords and webhooks if accidentally exposed. No external notification is configured automatically.

## Verification status
Local test run: 37 discovered, 30 passed, 7 skipped (5 original Flask tests, 1 WebSocket-origin test and 1 real Scapy packet test). Python compilation and JavaScript syntax checks passed. No live mDNS, DHCP capture, WebSocket handshake, Discord delivery or Gmail delivery was performed in this environment. Mock tests verify metadata extraction, persistence, name enrichment, notification thresholding and webhook validation. The Windows checks above are still required. Faculty approval of Windows instead of Raspberry Pi remains necessary for Week 1. Do not mark Weeks 2, 3, 7 and 8 completed until relevant live requirements are verified or approved by faculty.
