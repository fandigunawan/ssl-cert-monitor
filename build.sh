#!/bin/bash
set -e

echo "==> Downloading dependencies..."
go mod tidy

echo "==> Building ssl-monitor..."
CGO_ENABLED=1 go build -ldflags="-s -w" -o ssl-cert-monitor .

echo "==> Done. Run with: ./ssl-cert-monitor"
echo "==> Open http://localhost:8080 in your browser."
