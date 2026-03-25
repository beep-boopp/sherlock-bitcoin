#!/usr/bin/env bash
set -euo pipefail

PORT="${PORT:-3000}"
export PORT

exec go run cmd/web/main.go
