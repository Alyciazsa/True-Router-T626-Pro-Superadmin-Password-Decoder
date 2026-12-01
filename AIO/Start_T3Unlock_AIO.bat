@echo off
title T3Unlock AIO Local Bridge (Private)
cd /d "%~dp0"

set "PY_CMD="
where python >nul 2>nul && set "PY_CMD=python"
if not defined PY_CMD (
    where py >nul 2>nul && set "PY_CMD=py -3"
)
if not defined PY_CMD if exist "%LOCALAPPDATA%\Programs\Python\Python314\python.exe" (
    set "PY_CMD=%LOCALAPPDATA%\Programs\Python\Python314\python.exe"
)
if not defined PY_CMD if exist "%LOCALAPPDATA%\Programs\Python\Python313\python.exe" (
    set "PY_CMD=%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
)
if not defined PY_CMD if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" (
    set "PY_CMD=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
)
if not defined PY_CMD if exist "%LOCALAPPDATA%\Programs\Python\Launcher\py.exe" (
    set "PY_CMD=%LOCALAPPDATA%\Programs\Python\Launcher\py.exe -3"
)

if not defined PY_CMD (
    echo [ERROR] Python 3 was not found.
    pause
    exit /b 1
)

start "" http://127.0.0.1:8765/
%PY_CMD% t3unlock_bridge.py --port 8765
if errorlevel 1 pause
