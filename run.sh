#!/usr/bin/env bash
# One-command setup + run for macOS / Linux.
set -e
cd "$(dirname "$0")"

if [ ! -d "venv" ]; then
  echo "[*] Creating virtual environment..."
  python3 -m venv venv
fi

echo "[*] Installing dependencies..."
./venv/bin/pip install -q --upgrade pip
./venv/bin/pip install -q -r requirements.txt

echo "[*] Starting VoltVault on http://127.0.0.1:5000  (Ctrl+C to stop)"
echo "    The database is reseeded fresh on every start."
./venv/bin/python app.py
