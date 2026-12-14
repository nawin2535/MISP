@echo off
REM Onboard-Client.cmd - new client onboarding from USB (right-click > Run as administrator)
REM Step 0 (no onboard json yet) writes onboard\<host>.client.json ; install step needs admin.
setlocal
set "PSEXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
"%PSEXE%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Onboard-Client.ps1" %*
echo.
pause
