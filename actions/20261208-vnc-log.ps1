<#
อ่านอย่างเดียว: บรรทัด FAIL ของ Step 9 จาก log ล่าสุด ขึ้นการ์ด (ตัด IP / path ผู้ใช้)
#>
param([string]$ResultPath, [string]$BackupDir, [string]$LogDir = 'C:\install-sysmon\logs')
$ErrorActionPreference = 'Stop'
try {
    $log = Get-ChildItem -LiteralPath $LogDir -Filter 'ssjmuk-task_*.log' | Sort-Object LastWriteTime | Select-Object -Last 1
    $l = @(Get-Content -LiteralPath $log.FullName | Where-Object { $_ -match 'vnc: .*FAIL' -and $_ -notmatch 'SUMMARY' }) | Select-Object -Last 2
    $t = (($l -replace '^.*?vnc:\s*', '') -join ' / ') -replace '\d+\.\d+\.\d+\.\d+', 'x.x.x.x' -replace '(?i)(users\\)[^\\\s]+', '$1***' -replace '[^\x20-\x7E]', '?' -replace '[\[\]]', ''
    if (-not $t) { $t = 'no FAIL line' }
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $t.Substring(0, [Math]::Min(110, $t.Length))
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
