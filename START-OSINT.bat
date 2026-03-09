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

REM 1) Check if backend is already running
powershell -NoProfile -Command "try { $r=Invoke-WebRequest -UseBasicParsing -Uri 'http://localhost:8787/api/health' -TimeoutSec 2; if($r.StatusCode -eq 200){ exit 0 } else { exit 1 } } catch { exit 1 }"
if errorlevel 1 (
  REM 2) Start backend in minimized cmd
  start "OSINT Backend" /min cmd /c "cd /d ""%BACKEND%"" && ""%NODE_EXE%"" server.js"
)

REM 3) Wait until backend is up (max 30 seconds)
set /a TRY=0
:wait_loop
set /a TRY+=1
powershell -NoProfile -Command "try { $r=Invoke-WebRequest -UseBasicParsing -Uri 'http://localhost:8787/api/health' -TimeoutSec 2; if($r.StatusCode -eq 200){ exit 0 } else { exit 1 } } catch { exit 1 }"
if not errorlevel 1 goto open_app
if %TRY% GEQ 30 goto fail
timeout /t 1 /nobreak >nul
goto wait_loop

:open_app
start "" "http://localhost:8787/index.html"
exit /b 0

:fail
echo Backend did not start on http://localhost:8787
echo Open a terminal and run:
echo   cd "%BACKEND%"
echo   "%NODE_EXE%" server.js
pause
exit /b 1
