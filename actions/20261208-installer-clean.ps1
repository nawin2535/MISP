<#
ลบตัวติดตั้งที่ดาวน์โหลดค้าง (wps_wid*.exe) ใน Downloads ของทุกผู้ใช้ + นับโปรแกรมที่ติดตั้งอยู่
ข้ามโฟลเดอร์ / ไฟล์ที่เป็น reparse point (SYSTEM ลบตาม link ที่ผู้ใช้วางไว้ = ลบผิดที่)
#>
param([string]$ResultPath, [string]$BackupDir, [string]$UsersRoot = "$env:SystemDrive\Users")
$ErrorActionPreference = 'Stop'
try {
    $link = [IO.FileAttributes]::ReparsePoint
    $del = 0; $fail = 0
    foreach ($u in Get-ChildItem -LiteralPath $UsersRoot -Directory -Force | Where-Object { -not ($_.Attributes -band $link) }) {
        $d = Join-Path $u.FullName 'Downloads'
        if (-not (Test-Path -LiteralPath $d) -or ((Get-Item -LiteralPath $d -Force).Attributes -band $link)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $d -Filter 'wps_wid*.exe' -File -Force | Where-Object { -not ($_.Attributes -band $link) }) {
            try { Remove-Item -LiteralPath $f.FullName -Force; $del++ } catch { $fail++ }
        }
    }
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'Registry::HKEY_USERS\*\Software\Microsoft\Windows\CurrentVersion\Uninstall\*')
    $app = @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'WPS Office|Kingsoft' }).Count
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "del=$del fail=$fail installed=$app"
    if ($fail -or $app) { exit 2 }
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
