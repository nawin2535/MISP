@echo off
REM Onboard-Client.cmd - new client onboarding from USB (right-click > Run as administrator)
REM One run per machine: shows MAC, asks name/group/password, waits for the reserved IP, then installs.
setlocal
set "PSEXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
"%PSEXE%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Onboard-Client.ps1" %*
echo.
pause
