#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ ! -x .venv/bin/python ]]; then
  python3.11 -m venv .venv
  . .venv/bin/activate
  python -m pip install --upgrade pip
  pip install -r requirements.txt
fi
[[ -f .env ]] || cp .env.example .env
. .venv/bin/activate
exec python -m uvicorn api.app:app --host 127.0.0.1 --port 8000
