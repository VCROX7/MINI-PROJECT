@echo off
title SentinelIQ SOC Agent Launcher
echo ============================================================
echo   Starting SentinelIQ SOC Agent (Backend + Frontend)
echo ============================================================

:: Start Backend FastAPI server on port 8000
start "SentinelIQ Backend (FastAPI :8000)" cmd /k "cd /d %~dp0backend && python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload"

:: Start Frontend Next.js server on port 3000
start "SentinelIQ Frontend (Next.js :3000)" cmd /k "cd /d %~dp0 && npm run dev"

echo.
echo Servers have been launched in separate windows!
echo - Frontend: http://localhost:3000
echo - Backend:  http://localhost:8000 (API Docs: http://localhost:8000/docs)
echo ============================================================
timeout /t 5
