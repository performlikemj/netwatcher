# Suricata Setup for Netwatcher (macOS)

## Purpose
Run Suricata as netwatcher's IDS engine: Suricata does deep packet inspection
against signature rules and writes alerts to `eve.json`; netwatcher tails
that file, enriches each alert with device/traffic context, and surfaces it
in the dashboard alongside its own anomaly detections.

## Prerequisites
- macOS with Homebrew installed.
- Admin access (packet capture requires root, same as netwatcher itself).
- Know your LAN interface (`en0` on most Macs) and subnet.

## 1) Install Suricata
```bash
brew install suricata
```
This also pulls in a `suricata-update` command for managing rulesets.

Pull down a rule set (Emerging Threats Open by default):
```bash
sudo suricata-update
```
This downloads rules to `/opt/homebrew/var/lib/suricata/rules/suricata.rules`.
Re-run `sudo suricata-update` periodically (e.g. weekly) to keep rules fresh.

## 2) Configure `suricata.yaml`
Homebrew installs the config at `/opt/homebrew/etc/suricata/suricata.yaml`.
Edit it:

- **Capture interface** — under `af-packet:`, set the interface to your LAN
  NIC:
  ```yaml
  af-packet:
    - interface: en0
  ```
- **HOME_NET** — under `vars: address-groups:`, set this to your LAN CIDR so
  Suricata can tell internal from external traffic. Find your subnet with
  `ipconfig getifaddr en0` and your router's netmask (commonly `/24`):
  ```yaml
  vars:
    address-groups:
      HOME_NET: "[192.168.1.0/24]"
  ```
- **EVE JSON output** — confirm alert events are enabled under
  `outputs: - eve-log:` (this is on by default in the Homebrew config, but
  worth checking):
  ```yaml
  outputs:
    - eve-log:
        enabled: yes
        filetype: regular
        filename: eve.json
        types:
          - alert
  ```
- **Log directory** — set `default-log-dir` so you know exactly where
  `eve.json` lands:
  ```yaml
  default-log-dir: /opt/homebrew/var/log/suricata/
  ```
- **Rule path** — make sure `default-rule-path` and the `rule-files:` list
  point at the rules `suricata-update` downloaded:
  ```yaml
  default-rule-path: /opt/homebrew/var/lib/suricata/rules
  rule-files:
    - suricata.rules
  ```

## 3) Run Suricata
Packet capture needs root:
```bash
sudo suricata -c /opt/homebrew/etc/suricata/suricata.yaml -i en0
```
Leave this running in a terminal (or see the launchd note below to run it as
a background service). Confirm it started cleanly:
```bash
tail -f /opt/homebrew/var/log/suricata/suricata.log
```

### Optional: auto-start with launchd
To start Suricata at login instead of running it manually, create
`~/Library/LaunchAgents/com.suricata.ids.plist` pointing at
`/opt/homebrew/opt/suricata/sbin/suricata` with the same `-c`/`-i` args as
above, then:
```bash
launchctl load -w ~/Library/LaunchAgents/com.suricata.ids.plist
```
Because packet capture needs root, a LaunchAgent (which runs as your user)
will need `sudo`-equivalent privileges configured separately, or use a
LaunchDaemon (root-owned, in `/Library/LaunchDaemons`) instead — same
tradeoff netwatcher itself has (see `SOP.md`).

## 4) Point netwatcher at Suricata
Netwatcher's IDS integration is configured via environment variables:

- `NETWATCH_IDS_ENABLED=true` — turn on IDS alert ingestion.
- `NETWATCH_IDS_SOURCE=suricata_eve` — optional; the IDS source type. Defaults
  to `suricata_eve`; use `snort_unified2` or `snort_fast` for Snort instead
  (see the Snort keys below).
- `NETWATCH_IDS_SURICATA_EVE=/opt/homebrew/var/log/suricata/eve.json` — path to
  the eve.json file Suricata is writing (match whatever `default-log-dir`
  you set above).
- `NETWATCH_IDS_MIN_PRIORITY` — optional, filters out low-priority alerts
  (see Troubleshooting below).
- `NETWATCH_IDS_CORRELATION_WINDOW` — optional (default `5.0`); seconds around
  an IDS alert used to gather related connections and alerts for enrichment.

Snort instead of Suricata (set `NETWATCH_IDS_SOURCE` accordingly):
- `snort_unified2`: `NETWATCH_IDS_SNORT_SPOOL_DIR` (default `/var/log/snort`)
  and `NETWATCH_IDS_SNORT_PREFIX` (default `unified2.alert`).
- `snort_fast`: `NETWATCH_IDS_SNORT_ALERT_FILE` (default `/var/log/snort/alert`).

Example:
```bash
sudo NETWATCH_IF=en0 \
  NETWATCH_IDS_ENABLED=true \
  NETWATCH_IDS_SURICATA_EVE=/opt/homebrew/var/log/suricata/eve.json \
  uvicorn netwatcher.api:app --port 8080
```

## 5) Verify it's working
- Confirm `eve.json` is growing as traffic flows:
  ```bash
  tail -f /opt/homebrew/var/log/suricata/eve.json
  ```
- Trigger a benign test alert (the default ET Open ruleset includes a test
  signature for this):
  ```bash
  curl -s http://testmynids.org/uid/index.html
  ```
- Check netwatcher picked it up:
  ```bash
  curl -fsS 'http://localhost:8080/api/alerts?limit=5'
  ```
- Or just open the dashboard's **Alerts** view — Suricata-sourced alerts
  appear alongside netwatcher's own detections, enriched with device/vendor
  info when the source or destination IP is a known local device.

## Troubleshooting
- **Permission denied on `eve.json`**: netwatcher must be able to read the
  file Suricata (running as root) writes. Since netwatcher's own capture
  already requires `sudo`, run both as root and this isn't usually an issue;
  if you split them across users, `chmod`/`chown` the log directory so the
  netwatcher process can read it.
- **Interface name differs**: not every Mac uses `en0` for its primary LAN
  connection (e.g. `en1` on some laptops, or a USB/Thunderbolt adapter has
  its own name). Run `ifconfig` or check System Settings > Network to find
  the right interface name, and use the same one for both Suricata's
  `af-packet.interface` and netwatcher's `NETWATCH_IF`.
- **Too many/noisy alerts**: set `NETWATCH_IDS_MIN_PRIORITY` (e.g. `2`) to
  only surface higher-severity alerts (Suricata priority is 1=high,
  2=medium, 3=low by default in most rulesets).
- **DNS-based rules miss queries**: if devices on your network use DNS over
  HTTPS/TLS (DoH/DoT — common in modern browsers and some OS defaults),
  Suricata can't see plaintext DNS queries to inspect, which limits
  DNS-based detection (DGA domains, query floods, etc.) for that traffic.
  Netwatcher's own DNS detector (`detectors/dns_detector.py`) has the same
  blind spot for encrypted DNS.
