@echo off
setlocal
set "ROOT=%~dp0"
set "BACKEND=%ROOT%backend"
set "NODE_EXE=C:\Program Files\nodejs\node.exe"

if not exist "%NODE_EXE%" (
  where node >nul 2>nul
  if errorlevel 1 (
    echo node not found. Install Node.js LTS first.
    pause
    exit /b 1
  ) else (
    set "NODE_EXE=node"
  )
)

cd /d "%BACKEND%"
echo Starting backend from: %CD%
"%NODE_EXE%" server.js
echo.
echo Backend process ended. Press any key to close.
pause >nul
