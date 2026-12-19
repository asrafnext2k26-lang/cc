@echo off
setlocal
cd /d "%~dp0"
title TOTTHO - Setup
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\setup.ps1"
set "RESULT=%ERRORLEVEL%"
if not "%RESULT%"=="0" (
  echo.
  echo [ERROR] Setup failed. Review the error messages above.
) else (
  echo.
  echo Setup completed. Run start.bat to launch TOTTHO.
)
echo.
pause
exit /b %RESULT%
