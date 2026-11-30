@echo off
setlocal EnableExtensions
cd /d "%~dp0"

rem CodeProof launcher for Windows. Double-click to choose web or desktop mode.
rem Safe to run repeatedly: it reuses .venv and only installs when needed.
rem Pass --web or --desktop to skip the question; other arguments go to the app.

set "MODE=web"
set "MODE_SET="
set "REST="
:parse_args
if "%~1"=="" goto :parsed_args
if /i "%~1"=="--desktop" (
    set "MODE=desktop"
    set "MODE_SET=1"
) else if /i "%~1"=="--web" (
    set "MODE=web"
    set "MODE_SET=1"
) else (
    set "REST=%REST% %1"
)
shift
goto :parse_args
:parsed_args

if not defined REST if not defined MODE_SET (
    echo.
    echo Launch CodeProof in:
    echo   [W] Web browser  - same workspace, opens in your default browser
    echo   [D] Desktop window - same workspace, opens as a native app window
    set "CHOICE="
    set /p "CHOICE=Choose W or D [W]: "
    if /i "%CHOICE%"=="D" set "MODE=desktop"
    if /i "%CHOICE%"=="2" set "MODE=desktop"
)

rem --- Find a Python interpreter -------------------------------------------
set "PY="
for %%C in ("py -3.12" "py -3" "python" "python3") do (
    if not defined PY (
        %%~C -c "import sys" >nul 2>nul && set "PY=%%~C"
    )
)
if not defined PY (
    echo [ERROR] Python 3.10+ was not found on PATH.
    echo Install it from https://www.python.org/downloads/ and run this again.
    pause
    exit /b 1
)

rem --- Isolated environment -------------------------------------------------
if not exist ".venv\Scripts\python.exe" (
    echo Creating .venv with %PY% ...
    %PY% -m venv .venv
    if errorlevel 1 goto :fail
)
set "VPY=.venv\Scripts\python.exe"

"%VPY%" -c "import codeproof" >nul 2>nul
if errorlevel 1 (
    echo Installing CodeProof and optional checkers ...
    "%VPY%" -m pip install -e ".[checkers]"
    if errorlevel 1 goto :fail
)
if "%MODE%"=="desktop" (
    "%VPY%" -c "import webview" >nul 2>nul
    if errorlevel 1 (
        echo Installing the desktop window support ...
        "%VPY%" -m pip install -e ".[desktop]"
        if errorlevel 1 goto :fail
    )
)

echo.
if "%MODE%"=="desktop" (
    echo Opening the CodeProof desktop window. Same features, local only.
) else (
    echo CodeProof workspace: http://127.0.0.1:8765/
    echo Browser scans ask for explicit consent before running code or using the network.
)
echo Press Ctrl+C in this window to stop the server.
echo.

if "%MODE%"=="desktop" (
    "%VPY%" -m codeproof.cli desktop . %REST%
) else (
    if not defined REST (
        start "" /B powershell -NoProfile -Command "Start-Sleep -Seconds 2; Start-Process 'http://127.0.0.1:8765/'" >nul 2>nul
    ) else (
        echo Custom options detected; open the URL printed by the server manually.
    )
    "%VPY%" -m codeproof.cli serve . %REST%
)
if errorlevel 1 goto :fail
exit /b 0

:fail
echo.
echo [ERROR] CodeProof did not start. Fix the message above and try again.
pause
exit /b 1
