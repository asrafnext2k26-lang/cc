@echo off
setlocal
cd /d "%~dp0"
title TOTTHO - Create Admin
set "VENV_PY=%~dp0.venv\Scripts\python.exe"
if not exist "%VENV_PY%" (
  echo [ERROR] Python virtual environment not found. Run setup.bat first.
  pause
  exit /b 1
)
"%VENV_PY%" -c "import flask, dotenv, cryptography" >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Required Python packages are missing. Run setup.bat first.
  pause
  exit /b 1
)
if not exist ".env" if exist ".env.example" copy /y ".env.example" ".env" >nul
"%VENV_PY%" "create_admin.py"
set "RESULT=%ERRORLEVEL%"
echo.
if "%RESULT%"=="0" (
  echo Admin account setup completed.
) else (
  echo Admin account setup failed. Review the error message above.
)
pause
exit /b %RESULT%
