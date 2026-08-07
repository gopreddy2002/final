@echo off
setlocal
set "ROOT=%~dp0"
set "PATH=C:\Program Files\nodejs;%PATH%"

if not exist "%ROOT%backend\venv\Scripts\python.exe" (
  echo Backend venv missing. Run backend setup first.
  pause
  exit /b 1
)

if not exist "%ROOT%frontend\node_modules" (
  echo Frontend node_modules missing. Run npm install in frontend first.
  pause
  exit /b 1
)

> "%ROOT%frontend\.env.local" echo NEXT_PUBLIC_API_URL=http://127.0.0.1:8000/api/v1

echo Starting ThreatMap backend and frontend...
start "ThreatMap Backend" powershell -NoExit -ExecutionPolicy Bypass -Command "Set-Location -LiteralPath '%ROOT%backend'; .\venv\Scripts\python.exe -m uvicorn main:app --reload --host 127.0.0.1 --port 8000"
start "ThreatMap Frontend" powershell -NoExit -ExecutionPolicy Bypass -Command "$env:Path='C:\Program Files\nodejs;' + $env:Path; Set-Location -LiteralPath '%ROOT%frontend'; npm run dev"

timeout /t 6 /nobreak >nul
start "" "http://localhost:3000"
endlocal
