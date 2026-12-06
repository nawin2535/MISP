:: ssjmuk-isolate.cmd - wrapper; Wazuh AR "!ssjmuk-isolate.cmd" (manual only) -> PowerShell reads AR JSON from STDIN
@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files (x86)\ossec-agent\active-response\bin\ssjmuk-isolate.ps1"
endlocal
exit /b 0
