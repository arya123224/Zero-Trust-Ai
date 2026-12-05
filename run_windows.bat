@echo off
cd /d %~dp0
if not exist .venv\Scripts\python.exe (
  py -3.11 -m venv .venv
  call .venv\Scripts\activate.bat
  python -m pip install --upgrade pip
  pip install -r requirements.txt
)
if not exist .env copy .env.example .env
call .venv\Scripts\activate.bat
python -m uvicorn api.app:app --host 127.0.0.1 --port 8000
