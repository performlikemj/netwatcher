# Netwatcher SOP (Use + Update)

## Purpose
Provide a repeatable process to run the Netwatcher macOS app from `/Applications` and update it safely.

## Prerequisites
- This repo checked out: `/Users/michaeljones/Projects/netwatcher`
- macOS with admin access (password prompt required for packet capture)

## Daily Use (Run the App)
1) Open `/Applications/Netwatcher.app`.
2) Approve the macOS admin password prompt (a native dialog via `osascript`,
   not a Terminal `sudo` prompt).
3) A dedicated Safari window opens to the dashboard.
4) To stop Netwatcher, close that Safari window. The launcher polls whether
   the window is still open and kills the uvicorn process once it's closed.

Notes:
- The app bundle is `macos/Netwatcher.app`, built by the script below.
- The app opens the dashboard at `http://127.0.0.1:8080` by default.
- If the server is already running when you open the app again, it just
  opens a new Safari window to the dashboard instead of starting a second copy.

## Build / Update the App
Use this whenever you pull new code or make changes.

1) Rebuild the bundle from the repo:
```
cd /Users/michaeljones/Projects/netwatcher
./macos/build_app.sh
```

2) Quit the running app (close the Netwatcher Safari window).

3) Replace the app in `/Applications`:
```
rm -rf /Applications/Netwatcher.app
ditto /Users/michaeljones/Projects/netwatcher/macos/Netwatcher.app /Applications/Netwatcher.app
```

## Troubleshooting
- App shows a "not built yet" dialog:
  - Run `./macos/build_app.sh` first (see below), then relaunch.
- App doesn’t start after the password prompt:
  - Check the log file: `~/Library/Logs/netwatcher/netwatcher-app.log`.
- Dashboard doesn’t open:
  - Confirm the server is running: `curl -fsS http://127.0.0.1:8080/healthz`.
- Server keeps running after closing the dashboard window:
  - The launcher only watches the Safari window it opened; if you navigated
    that tab away or closed Safari entirely instead of the window, the
    watcher loop exits and stops the server on its next check (~2s), but if
    Safari itself was force-quit the uvicorn process may need to be killed
    manually (`pkill -f "uvicorn netwatcher.api"`).

## Optional Environment Overrides
You can set these before launching (or use `launchctl setenv` if you need persistence):
- `NETWATCH_IF` (default `en0`)
- `NETWATCH_PORT` (default `8080`)
