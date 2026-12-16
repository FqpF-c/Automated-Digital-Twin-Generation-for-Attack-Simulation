@echo off
REM Double-click to install (first run only) and start the simulator on Windows.
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js was not found. Install the LTS version from https://nodejs.org and run this file again.
  pause
  exit /b 1
)
if not exist node_modules (
  echo Installing dependencies, this only happens once...
  call npm install
  if errorlevel 1 (
    pause
    exit /b 1
  )
)
echo Starting the simulator. Your browser opens at http://localhost:5173 (press Ctrl+C here to stop).
call npm run dev
pause
