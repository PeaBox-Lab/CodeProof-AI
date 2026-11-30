@echo off
rem Shortcut for the native CodeProof desktop window.
call "%~dp0start-windows.bat" --desktop %*
exit /b %ERRORLEVEL%
