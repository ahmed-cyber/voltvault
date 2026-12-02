@echo off
REM One-command setup + run for Windows.
cd /d "%~dp0"

if not exist venv (
  echo [*] Creating virtual environment...
  python -m venv venv
)

echo [*] Installing dependencies...
venv\Scripts\python -m pip install -q --upgrade pip
venv\Scripts\python -m pip install -q -r requirements.txt

echo [*] Starting VoltVault on http://127.0.0.1:5000  (Ctrl+C to stop)
echo     The database is reseeded fresh on every start.
venv\Scripts\python app.py
