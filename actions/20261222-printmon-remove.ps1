# ย้อนกลับ actions/20261222-printmon.ps1 (เทียบ uninstall_central_agent.bat ของน้อง แต่ไม่มี pause) ; ใช้เมื่อสั่งถอน :
#   เอาแถว pm1 ออกจาก $Actions + เอาเครื่องออกจาก group PrintCenter ก่อน (ไม่งั้นรอบถัดไปลงคืน) แล้วเพิ่มแถวไฟล์นี้
# คง ShowJobTitleInEventLogs / PrintService log ไว้ (ไม่กระทบการพิมพ์ ; ถอดเองถ้าต้องการ)
param([string]$ResultPath, [string]$BackupDir)
$ErrorActionPreference = 'Stop'
$task = 'PrinterMonitorCentralAgent'
$dir = Join-Path $env:ProgramData 'PrinterMonitorAgent'
$step = 'task'
try {
    Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    $step = 'proc'
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object { "$($_.CommandLine)" -like '*PrinterMonitorAgent\central_agent.ps1*' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 2
    $step = 'dir'
    if (Test-Path -LiteralPath $dir) { [IO.Directory]::Delete($dir, $true) }
    $step = 'fw'
    Get-NetFirewallRule -DisplayName 'Allow Printer Monitor Agent Outbound (80,443)' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    $left = 0
    if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) { $left++ }
    if (Test-Path -LiteralPath $dir) { $left++ }
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "removed left=$left"
    if ($left) { exit 2 }
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error $step line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
