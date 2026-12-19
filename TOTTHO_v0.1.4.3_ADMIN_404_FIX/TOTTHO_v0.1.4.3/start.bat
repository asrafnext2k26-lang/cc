@echo off
setlocal
cd /d "%~dp0"
title TOTTHO Server
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\start.ps1"
set "RESULT=%ERRORLEVEL%"
if not "%RESULT%"=="0" (
  echo.
  echo [ERROR] TOTTHO did not start. Review the messages above.
)
echo.
pause
exit /b %RESULT%
