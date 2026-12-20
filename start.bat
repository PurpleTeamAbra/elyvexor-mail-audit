@echo off
if not exist .venv (
  py -m venv .venv
)
.venv\Scripts\python -m pip install -r requirements.txt
if not defined HOST set HOST=127.0.0.1
if not defined PORT set PORT=5001
.venv\Scripts\waitress-serve.exe --host=%HOST% --port=%PORT% app:app
