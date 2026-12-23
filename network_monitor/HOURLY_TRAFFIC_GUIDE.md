# NetGuardian 2.0 — Hourly Device Traffic

## What changed
The dashboard now has an **Hourly Traffic** tab and a **Traffic graph** button on each known device row. Choose a device by hostname, last IP and MAC address. The graph shows the previous 23 local clock hours and the current, partial hour. Toggle between observed bytes and packets. The summary shows total observed bytes, packet count, traffic peak hour and hours containing validated samples. Each bar offers an exact timestamp and values, and the expandable hourly table lists all 24 buckets.

A gray marker means **no valid data**, not zero traffic. The current hour is yellow and incomplete. A cyan bar represents captured values from valid interval samples. Traffic is attributed to the observed sender MAC rather than a person's identity or complete Internet/data-plan usage. Only visible network traffic is counted; client isolation, switched Ethernet or capture permissions can limit visibility. Existing capture-validity rules are preserved. Intervals belong to the hour in which they were logged, so intervals crossing an hour boundary are not split across buckets. Times follow the monitor's local clock.

## Upgrading an existing installation
1. Close both NetGuardian windows (Ctrl+C), and back up your existing project folder.
2. Extract the updated ZIP separately. Copy the contents of its inner NetGuardian_2.0 folder into your existing NetGuardian_2.0 folder, allowing matching source files to be replaced. Keep your original data and .venv folders. They are not included in this clean ZIP.
3. Double-click START NETGUARDIAN.bat, approve the scanner permission prompt, authorize monitoring if permitted, and log in to the browser. Hard-refresh (Ctrl+F5) if necessary.
4. Click Hourly Traffic or use Traffic graph next to a device in Devices Inventory. No new Python dependencies or settings are required. The database index is added automatically at initialization.

For a fresh installation, follow ONE_CLICK_START.md and run setup.bat once. For a synthetic demonstration, close live processes and double-click start_demo.bat; the updated demo seeds fictional historical hourly samples and displays the synthetic-demo label. Do not run live capture on unauthorized networks.

## Implementation and testing
- `scanner/db.py`: indexed, parameterized per-MAC, time-bounded aggregation from existing valid connection records; preserves inventory and history.
- `dashboard/app.py`: authenticated read-only endpoint `/api/device-hourly/<mac>`. Validates MAC and rejects unknown devices.
- `dashboard/templates/index.html`: dropdown, chart, table, metric toggle and independent data refresh.
- `demo.py`: synthetic backdated samples, no live network scan.
- `tests/test_hourly_traffic.py`: four SQLite tests and two authenticated Flask API tests.
- `HOURLY_TRAFFIC_TEST_RUN.txt`: actual latest validation output. The earlier TEST_RUN.txt applies to the prior release.

The Linux test environment lacked Flask, Scapy and a working Chromium executable, so the full API tests and packet tests could not run there and browser rendering was not verified. SQLite aggregation, core regression tests and Node frontend logic checks ran successfully. Run run_tests.bat with all project dependencies installed, then verify the new tab on your Windows monitor.
