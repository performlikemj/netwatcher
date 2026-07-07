# Netwatcher User Guide

The owner's manual for running netwatcher as a home SIEM: starting it, reading
the dashboard, triaging alerts, and tuning detection to your network.

## What netwatcher does

Netwatcher sniffs your LAN interface, keeps sliding-window traffic metrics,
and runs several detectors over that traffic:

- **Port scan** — a host touching an unusual number of distinct destination
  ports inside the analysis window.
- **Bytes spike** — a single transfer well above a host's rolling baseline.
- **Beaconing** — regular, evenly-spaced connections to the same peer,
  consistent with C2 check-ins.
- **DNS anomalies** — high-entropy/DGA-looking domains and query floods.
- **Behavioral baselines** — per-device EMA baselines for traffic volume,
  ports touched, and active hours; alerts when a device deviates from its own
  history.
- **New external peer / lateral movement** — a device's first-ever connection
  to an external host, or one device reaching out to many internal hosts.

On top of its own detectors, netwatcher can optionally ingest alerts from a
real IDS (Suricata or Snort), enrich them with device/traffic context, and
show them in the same Alerts view. A YAML rule engine lets you write custom
detection/whitelist/suppression rules without touching code. And an on-device
AI report summarizes recent activity in plain English, once or twice a day.

Everything runs locally: state lives in a SQLite database under
`~/.netwatcher/`, and AI report generation runs entirely on-device via Apple
Foundation Models — nothing is sent off the machine. See
[Data & privacy](#data--privacy) below.

## Starting netwatcher

### Option A: the macOS app (recommended for daily use)

Build the app bundle once (rebuild after pulling new code):

```bash
cd /Users/michaeljones/Projects/netwatcher
./macos/build_app.sh
```

Then drag/copy `macos/Netwatcher.app` into `/Applications` and double-click
it:

1. A native macOS admin-password dialog (via `osascript`, not a Terminal
   `sudo` prompt) asks for credentials so it can start packet capture.
2. The launcher waits for the server's `/healthz` to come up, then opens a
   dedicated Safari window pointed at the dashboard.
3. **Closing that Safari window stops the server.** Re-launching the app
   while a server is already running just opens a new dashboard window
   instead of starting a second copy.

Full day-to-day operation, update, and troubleshooting steps (log file
location, "not built yet" dialog, force-quit recovery) are in `SOP.md` — that
is the source of truth for the app-bundle flow.

### Option B: dev/CLI (for development or headless boxes)

```bash
cd /Users/michaeljones/Projects/netwatcher
source .venv/bin/activate   # after: python3 -m venv .venv && pip install -e .[dev]
sudo NETWATCH_IF=en0 uvicorn netwatcher.api:app --port 8080
```

Open `http://localhost:8080`. `sudo` is required because live packet capture
needs raw-socket access. Set `NETWATCH_IF` to your LAN interface if it isn't
`en0` (check with `ifconfig` or System Settings > Network).

## The dashboard tour

The dashboard has six tabs: **Overview, Alerts, Devices, Investigate,
Search, Reports.**

### Overview

At-a-glance stats (alerts in the last 24h, device count, bytes), the current
window's bytes/packets/unique-ports-per-host breakdown, a live traffic chart,
recent alerts, and active devices.

### Alerts

The full alert list with filters: severity, alert type, and
acknowledged/unacknowledged. Rows for suppressed alerts render dimmed and
italic; acknowledged (but not suppressed) rows render dimmed. Click **Apply**
after changing filters.

Click any alert row to open the **drill-down modal**, which has four tabs:

- **Overview** — the alert's core fields plus a **"Why this fired"** line
  that explains the specific trigger in plain language (e.g. "Touched 34
  distinct ports in the analysis window (threshold 20)." or "Transferred
  128.4 MB, 4.2σ above baseline (mean 12.1 MB)."). This is generated
  client-side from the alert's raw detection data, so it's always specific to
  that alert rather than a generic description.
- **Related** — other connections, DNS queries, and sibling alerts from the
  same source IP within a time window around the anchor alert (default ±15
  minutes), so you can see what else that host was doing.
- **Device** — the source device's MAC, vendor guess, known/unknown status,
  and first/last-seen timestamps.
- **Raw** — the underlying alert JSON, for when you want the exact numbers.

At the bottom of the modal: an **Acknowledge** button with an optional notes
field, and a **Suppress** button. Acknowledging records who/when/notes but
keeps the alert visible (dimmed); suppressing removes it from active
consideration (dimmed + italic) and is meant for "this is expected, stop
showing it to me" rather than "I've read this."

### Devices

All devices netwatcher has seen, with MAC, vendor guess, first/last seen, and
alert counts. Filter by known/unknown or search by MAC/vendor/label. Clicking
a device opens its host profile: traffic history chart, recent alerts, and
enrichment info.

### Investigate

Ad-hoc lookup for a specific IP: enter an address and see its traffic stats
(bytes in/out, packets, unique peers), its alerts, top destinations, a
connection flow graph, and a raw connections table. Useful when you want to
pivot from "something looks off" straight to "what has this IP been doing."

### Search

Free-text query bar (e.g. `ip:192.168.1.1 type:port_scan severity:3`) over
alerts/connections, with a "unique IPs only" toggle and pagination.

### Reports

AI-generated security summaries. Pick a period (24h / 7d) and click
**Generate** for an on-demand report, or let the daily auto-report run on its
own schedule (`NETWATCH_REPORT_SCHEDULE`, default `daily@08:00` local time).
Reports list with a one-line preview; click one to read the full
Markdown summary (alert totals by severity, top alerts, new devices, top
talkers, anomalous DNS — grounded only in that period's data).

If Generate returns a **503 "model unavailable"** banner, the on-device AI
helper isn't ready. Fix:

1. Build the native helper: `native/build.sh` (produces
   `native/bin/nw-ai-report`).
2. Make sure Apple Intelligence is enabled on this Mac (System Settings >
   Apple Intelligence & Siri) — the helper needs macOS 26+ with Apple
   Foundation Models available.

## Reviewing alerts: a simple workflow

1. **Triage** in the Alerts tab: filter to unacknowledged, sort by severity,
   scan titles.
2. **Drill down** on anything not obviously routine: read "Why this fired,"
   check Related for context, check Device to see if it's a known/trusted
   machine.
3. **Decide**:
   - Legitimate but noteworthy → **Acknowledge** with a short note (what it
     was, e.g. "printer firmware check-in").
   - Expected and recurring (e.g. your NAS backing up nightly) →
     **Suppress**, and consider adding a whitelist/suppression rule (below)
     so it doesn't need manual triage every time.
   - Genuinely suspicious → leave unacknowledged, investigate the IP further,
     and consider tightening rules or checking the device itself.

## Tuning detection with rules

Netwatcher hot-reloads YAML rule files from `NETWATCH_RULES_DIR` (default
`~/.netwatcher/rules/`). Three rule types:

- **whitelist** — skip detection entirely for matching events.
- **suppression** — drop alerts of a given type/source before they're
  persisted or trigger a notification.
- **detection** — raise a custom alert when every listed condition matches.

Supported operators: `eq`, `ne`, `gt`, `lt`, `gte`, `lte`, `in`, `not_in`,
`in_network`, `not_in_network`, `between`, `not_between`, `matches` (regex),
`contains`, `starts_with`, `ends_with`. Named lists can be defined once and
referenced from conditions as `@list:<name>`.

A full worked example — whitelisting your DNS resolver, suppressing noisy
new-peer alerts from a monitoring box, and a custom detection rule for
outbound SSH to the internet — is in `docs/rules-examples.yaml`. Drop a
`.yaml` file with the same shape into `~/.netwatcher/rules/` and it takes
effect without a restart.

## Configuration reference

All settings are environment variables (see `src/netwatcher/config.py` for
the authoritative list). The ones you're most likely to touch:

| Variable | Default | Purpose |
|---|---|---|
| `NETWATCH_IF` | `en0` | Interface to sniff |
| `NETWATCH_BPF` | (none) | Optional BPF capture filter, e.g. `tcp or udp` |
| `NETWATCH_WINDOW_SECONDS` | `60` | Analysis window length |
| `NETWATCH_PORTSCAN_PORTS` | `20` | Unique-port threshold for port-scan alerts |
| `NETWATCH_BYTES_SIGMA` | `3.0` | Std-dev threshold for bytes-spike alerts |
| `NETWATCH_BYTES_SPIKE_MIN_SAMPLES` | `10` | Minimum samples before spike detection kicks in for a host |
| `NETWATCH_BYTES_SPIKE_MIN_BYTES` | `10000` | Floor below which a spike is ignored regardless of sigma |
| `NETWATCH_STREAM_INTERVAL` | `1.0` | Dashboard WebSocket emit interval (seconds) |
| `NETWATCH_DB_PATH` | `~/.netwatcher/netwatcher.db` | SQLite database location |
| `NETWATCH_RETENTION_ALERTS_DAYS` | `90` | How long alerts are retained |
| `NETWATCH_RETENTION_TRAFFIC_DAYS` | `7` | How long raw traffic/connection rows are retained |
| `NETWATCH_DETECTORS_ENABLED` | `true` | Master switch for the detector stack |
| `NETWATCH_RULES_DIR` | `~/.netwatcher/rules` | Where YAML rule files are loaded from |
| `NETWATCH_RULES_ENABLED` | `true` | Master switch for the rule engine |
| `NETWATCH_AI_HELPER_PATH` | `native/bin/nw-ai-report` (repo-relative) | Path to the on-device report helper binary |
| `NETWATCH_AI_TIMEOUT` | `120` | Seconds to wait for the AI helper before failing the report |
| `NETWATCH_AI_MODEL` | `apple-foundation-on-device` | Label recorded against generated reports |
| `NETWATCH_REPORT_SCHEDULE` | `daily@08:00` | Local-time schedule for the automatic report; set empty to disable |
| `NETWATCH_NOTIFY_URLS` | (empty) | Comma-separated Apprise URLs (`mailto://`, `pushover://`, `slack://`, …) |
| `NETWATCH_NOTIFY_COOLDOWN` | `300` | Seconds to suppress repeat notifications for the same alert key |
| `NETWATCH_IDS_ENABLED` | `false` | Turn on IDS (Suricata/Snort) alert ingestion |
| `NETWATCH_IDS_SOURCE` | `suricata_eve` | `suricata_eve`, `snort_unified2`, or `snort_fast` |
| `NETWATCH_IDS_SURICATA_EVE` | `/var/log/suricata/eve.json` | Path Suricata writes `eve.json` to |
| `NETWATCH_IDS_MIN_PRIORITY` | `3` | Drop IDS alerts less severe than this priority |
| `NETWATCH_IDS_CORRELATION_WINDOW` | `5.0` | Seconds around an IDS alert used to gather enrichment context |
| `NETWATCH_HOME_GATEWAY_IP` | (empty) | Pin the home network by gateway IP (primary fingerprint); overrides the dashboard value (see below) |
| `NETWATCH_HOME_GATEWAY_MAC` | (empty) | Optionally strengthen the pin with the gateway MAC; overrides the dashboard value (see below) |

## Taking your laptop away from home

Netwatcher is built to watch *your* network. If you carry the same laptop to a
cafe or the office, capturing those foreign networks pollutes your device
inventory and traffic baselines — and sniffing a network you don't own is poor
etiquette. The **home-network guard** handles this automatically.

**How it works.** Netwatcher fingerprints your network by its default gateway
(your router) rather than the Wi-Fi name — SSIDs can be duplicated or spoofed,
and modern macOS won't even let a background service read the SSID without
Location permission. The fingerprint is a *hybrid* of two signals:

- The gateway's **IP address**, always readable while you're online. This is the
  primary signal.
- The gateway's **MAC address**, which is a stronger identifier (an IP can be
  reused by a different router elsewhere) but isn't always readable — some
  runtime contexts show an empty ARP cache, and some routers (e.g. Cisco HSRP
  virtual gateways) filter the probes used to read it.

When the MAC can be read on both your saved home network and the current one, it
decides. When it can't, the gateway IP decides. The MAC strengthens the verdict
but never gates it: this is a data-hygiene guard, not a security control, so it
deliberately errs toward *keeping monitoring on at home* rather than risk a false
pause. Every 15 seconds the guard checks the current gateway:

- **On your home network** → monitoring runs normally. The header shows a green
  **Home** pill.
- **On any other network** → monitoring pauses. No packets are analyzed, no
  devices or alerts are recorded. The header shows **Away — paused** and a
  banner explains the pause.
- **Offline** (no network) → monitoring pauses (**Offline** pill).

When you get home, monitoring resumes on its own within a few seconds.

**One-click setup.** Until you tell it which network is home, the guard is off
and netwatcher monitors everywhere (the original behavior). While on your home
network, click **Set current network as home** in the header (or the banner on
the Overview). That's it — the choice is saved and survives restarts. To undo
it, use the **clear** link shown while at home.

**Pinning via environment.** For headless setups you can pin the home gateway
directly with `NETWATCH_HOME_GATEWAY_IP` (e.g. `10.0.0.1`) and/or
`NETWATCH_HOME_GATEWAY_MAC` (lowercase `aa:bb:cc:dd:ee:ff`). Setting the IP alone
is enough; add the MAC for a stronger match where it's readable. When either is
set it takes precedence over the dashboard value and the dashboard controls are
disabled.

## Going deeper

- **Suricata IDS integration** — install, configure, and wire Suricata into
  netwatcher so signature-based alerts show up enriched in the Alerts view:
  see `docs/SETUP-SURICATA.md`.
- **Notifications** — set `NETWATCH_NOTIFY_URLS` to one or more
  [Apprise](https://github.com/caronc/apprise) URLs to get push/email/webhook
  notifications when alerts fire, with `NETWATCH_NOTIFY_COOLDOWN` deduping
  repeats of the same alert key.

## Data & privacy

Everything netwatcher does stays on this machine:

- Packet capture, detection, and storage are all local; alert/traffic/device
  data lives in a SQLite database at `~/.netwatcher/netwatcher.db`.
- AI report generation runs on-device via Apple Foundation Models (through
  the `native/nw-ai-report` helper) — no traffic data, alerts, or prompts are
  sent to any external service.
- The only outbound network traffic netwatcher itself generates is whatever
  you configure via `NETWATCH_NOTIFY_URLS` (e.g. a Slack webhook or SMTP
  server you choose).
