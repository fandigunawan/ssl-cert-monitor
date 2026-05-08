# SSL Sentinel

A self-contained SSL certificate expiry monitor written in Go.

## Requirements

- Go 1.21+
- GCC (for CGo / SQLite)  
  - Ubuntu/Debian: `sudo apt install gcc`
  - macOS: `xcode-select --install`

## Build

```bash
chmod +x build.sh
./build.sh
```

Or manually:

```bash
go mod tidy
CGO_ENABLED=1 go build -ldflags="-s -w" -o ssl-cert-monitor .
```

## Run

```bash
./ssl-cert-monitor
```

Open **http://localhost:8080** in your browser.

The HTML/JS frontend is embedded inside the binary via Go's `embed` package. The SQLite database (`ssl_monitor.db`) is created in the working directory on first run.

## Features

- Add domains and instantly check their TLS certificate
- Table showing host, common name, issuer, expiry date, and days remaining
- Color-coded status: OK / ≤7d / ≤3d / ≤1d / Expired / Error
- Browser push notifications for expiring certs (1d, 3d, 7d thresholds)
- In-app toast notifications
- Auto-refresh every 60s (UI)
- Persistent storage via embedded SQLite
- Single self-contained binary — no external files needed at runtime
- Export and import domains
- Table pagination and filters

## Disclaimer
Made with the help of Claude Sonnet 4.6