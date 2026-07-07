# netwatcher

Lightweight home network monitoring agent with a SOC-style web dashboard. Captures packets (requires sudo for live sniffing on macOS), computes simple anomaly scores, and streams metrics to a FastAPI dashboard.

## Features
- Live packet capture via scapy with pluggable sources
- Sliding-window metrics (bytes/host, connection rates, unique ports) and basic anomaly scoring
- Port-scan heuristic detection
- Passive IP→MAC mapping with vendor guesses for common home gear
- FastAPI dashboard with WebSocket live updates and SOC-themed UI
- Optional push/email/webhook notifications via Apprise with cooldown dedupe
- SQLite-free in-memory state; designed for low-overhead home use

## Quick start
```bash
cd ~/Projects/netwatcher
python3 -m venv .venv
source .venv/bin/activate
pip install -e .[dev]
# run (interface name may differ, en0/en1 on macOS)
sudo NETWATCH_IF=en0 uvicorn netwatcher.api:app --port 8080
```
Open http://localhost:8080 for the dashboard.

## Run on startup (macOS LaunchAgent)
LaunchAgents run as your user (no sudo). If you need live sniffing on macOS, you may need a LaunchDaemon instead.

```bash
# install deps in the project venv
python3 -m venv .venv
source .venv/bin/activate
pip install -e .[dev]

# install LaunchAgent
mkdir -p ~/Library/LaunchAgents
cp launchagent/com.performlikemj.netwatcher.plist ~/Library/LaunchAgents/
launchctl load -w ~/Library/LaunchAgents/com.performlikemj.netwatcher.plist
```

To stop it:
```bash
launchctl unload -w ~/Library/LaunchAgents/com.performlikemj.netwatcher.plist
```

Environment knobs:
- `NETWATCH_IF` (default `en0`): interface to sniff
- `NETWATCH_BPF` (optional): BPF filter string, e.g. `tcp or udp`
- `NETWATCH_WINDOW_SECONDS` (default `60`): analysis window
- `NETWATCH_PORTSCAN_PORTS` (default `20`): unique ports threshold
- `NETWATCH_BYTES_SIGMA` (default `3.0`): spike sensitivity
- `NETWATCH_STREAM_INTERVAL` (default `1.0`): dashboard emit interval (seconds)
- `NETWATCH_NOTIFY_URLS` (comma-separated Apprise URLs, default empty): e.g. `mailto://me@home`, `pushover://token/user`, `slack://token/chan`
- `NETWATCH_NOTIFY_COOLDOWN` (default `300`): seconds to suppress repeat notifications for same alert key
- `NETWATCH_HOME_GATEWAY_IP` / `NETWATCH_HOME_GATEWAY_MAC` (default empty): pin the home network so monitoring auto-pauses away from home. The gateway IP is the primary fingerprint; the MAC strengthens it when readable. Either overrides the value set from the dashboard (see the "Taking your laptop away from home" section in `docs/USER-GUIDE.md`)

## macOS app bundle (drag to /Applications)
Build a self-contained app bundle that runs from `/Applications` and prompts for admin credentials:

```bash
./macos/build_app.sh
```

This copies the source tree and a fresh virtualenv (with netwatcher installed) into
`macos/Netwatcher.app/Contents/Resources/{app,venv}`. Then copy `macos/Netwatcher.app`
into `/Applications` and double-click it. The app uses a native macOS admin-password
dialog (via `osascript`, not a Terminal `sudo` prompt) to start packet capture, waits
for `/healthz` to come up, and opens a dedicated Safari window for the dashboard.
Closing that window stops the server. Re-launching the app while the server is
already running just opens a new dashboard window instead of starting a second copy.
See `SOP.md` for day-to-day use and troubleshooting.

## Interpreting the dashboard
- Bytes / Host: total bytes sent by each source IP inside the current window.
- Packets / Host: packet count per source IP inside the window.
- Unique Ports: how many distinct destination ports each source IP touched; high counts may indicate scanning or service discovery.
- Alerts:
  - `port_scan`: source hit >= `NETWATCH_PORTSCAN_PORTS` distinct destination ports within the window.
- `bytes_spike`: single packet exceeded `mu + sigma*NETWATCH_BYTES_SIGMA` for that host within the window.
- Devices table: last seen MAC/vendor guess (common OUIs only); data appears after the first few packets that include L2 headers.

## Documentation
See `docs/USER-GUIDE.md` for the full owner's manual (dashboard tour, alert triage workflow, rule tuning, config reference).

## Safety
- Read-only monitoring; no packets are modified or blocked.
- State kept in-memory; no writes outside this project folder.
- If scapy sniffing is unavailable, you can feed pcap files or synthetic events (see `DummyPacketSource`).
