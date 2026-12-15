<#
ดัชนี Windows Search เสีย (ESE 0x8e5e0210 = ไฟล์ log ของฐานข้อมูลหาย) -> service ล้มแล้วเปิดใหม่วน
พ่น WER 1001 "WsearchHealth" ~160,000 ครั้ง/วัน ท่วม Wazuh (15 ธ.ค. 69)
ซ่อม: ย้ายดัชนีเก่าออก -> SetupCompletedSuccessfully = 0 -> เปิด service ให้สร้างใหม่ -> นับ event ซ้ำ
ยังท่วม = ปิด service (ค้นหาใน Explorer / Outlook ช้าลง แต่ใช้ได้) ; ไม่แตะไฟล์ของผู้ใช้ ดัชนีสร้างใหม่ได้จากไฟล์เดิม
ย้อนกลับ: reg import wsearch-*.reg ใน BackupDir ; ดัชนีเก่า = โฟลเดอร์ Windows.csoc-* ข้างของใหม่
#>
param([string]$ResultPath, [string]$BackupDir,
    [string]$RegKey = 'HKLM:\SOFTWARE\Microsoft\Windows Search',
    [string]$SvcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\WSearch',
    [int]$LookbackMin = 10, [int]$WaitSec = 90, [int]$Limit = 20)
$ErrorActionPreference = 'Stop'
function Write-Res([string]$T) { Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $T }
function Get-Flood([datetime]$Since) {
    @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Windows Error Reporting'; Id = 1001; StartTime = $Since } -MaxEvents 5000 -ErrorAction SilentlyContinue |
        Where-Object { @($_.Properties | ForEach-Object { $_.Value }) -contains 'WsearchHealth' }).Count
}
function Stop-Search {
    # Disabled ก่อน: ไม่งั้น SCM / Explorer เปิดกลับระหว่างย้ายโฟลเดอร์
    Set-Service -Name WSearch -StartupType Disabled
    Stop-Service -Name WSearch -Force -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 10 -and "$((Get-Service WSearch).Status)" -ne 'Stopped'; $i++) { Start-Sleep -Seconds 3 }
    Stop-Process -Name SearchIndexer, SearchProtocolHost, SearchFilterHost -Force -ErrorAction SilentlyContinue
}
$step = 'init'
try {
    $svc = Get-Service WSearch -ErrorAction SilentlyContinue
    if (-not $svc) { Write-Res 'no-service'; exit 0 }
    $before = Get-Flood (Get-Date).AddMinutes(-$LookbackMin)
    if ($before -lt $Limit -and "$($svc.Status)" -eq 'Running') { Write-Res "healthy before=$before"; exit 0 }
    $ours = @(Get-ChildItem -LiteralPath $BackupDir -Filter 'wsearch-*.reg' -ErrorAction SilentlyContinue).Count
    # Disabled โดยไม่มี backup ของเรา = คนอื่นตั้งใจปิด ไม่เปิดให้
    if ((Get-ItemProperty -LiteralPath $SvcKey).Start -eq 4 -and -not $ours) { Write-Res "already-disabled before=$before"; exit 0 }
    $stamp = Get-Date -Format 'yyyyMMddHHmmss'
    $disk = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'disk', 'Ntfs', 'Microsoft-Windows-Ntfs'; Level = 1, 2, 3; StartTime = (Get-Date).AddDays(-30) } -MaxEvents 999 -ErrorAction SilentlyContinue).Count

    $step = 'backup'
    & reg.exe export ($RegKey -replace '^(HK\w+):', '$1') (Join-Path $BackupDir "wsearch-$stamp.reg") /y | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'backup failed' }
    $dir = [Environment]::ExpandEnvironmentVariables("$((Get-ItemProperty -LiteralPath $RegKey).DataDirectory)")
    if (-not $dir) { $dir = Join-Path $env:ProgramData 'Microsoft\Search\Data' }
    $idx = Join-Path $dir 'Applications\Windows'
    $mb = 0
    if (Test-Path -LiteralPath $idx) {
        $files = @(Get-ChildItem -LiteralPath $idx -Recurse -File -Force -ErrorAction SilentlyContinue)
        $files | Select-Object Name, Length, LastWriteTime | Export-Csv -LiteralPath (Join-Path $BackupDir "wsearch-files-$stamp.csv") -NoTypeInformation -Encoding UTF8
        $mb = [int](($files | Measure-Object Length -Sum).Sum / 1MB)
    }

    $step = 'stop'
    Stop-Search
    $step = 'move'
    for ($i = 0; (Test-Path -LiteralPath $idx) -and $i -lt 5; $i++) {
        try { Rename-Item -LiteralPath $idx -NewName "Windows.csoc-$stamp" } catch { Start-Sleep -Seconds 3 }
    }
    $moved = -not (Test-Path -LiteralPath $idx)
    $good = $false; $after = -1
    if ($moved) {
        $step = 'rebuild'
        Set-ItemProperty -LiteralPath $RegKey -Name SetupCompletedSuccessfully -Value 0 -Type DWord
        Set-Service -Name WSearch -StartupType Automatic
        & sc.exe config WSearch start= delayed-auto | Out-Null    # ค่าเริ่มของ Windows ; Set-Service 5.1 ตั้ง delayed ไม่ได้
        $t1 = Get-Date
        Start-Service -Name WSearch -ErrorAction SilentlyContinue
        Start-Sleep -Seconds $WaitSec
        $after = Get-Flood $t1
        $good = $after -le 3 -and "$((Get-Service WSearch).Status)" -eq 'Running' -and (Test-Path -LiteralPath $idx)
    }
    $info = "before=$before/${LookbackMin}m after=$after/${WaitSec}s old=${mb}MB disk=$disk"
    if ($good) { Write-Res "rebuilt $info"; exit 0 }
    $step = 'disable'
    Stop-Search
    $t2 = Get-Date
    Start-Sleep -Seconds 20
    $left = Get-Flood $t2
    Write-Res "disabled $info moved=$moved left=$left"
    if ($left -le 3) { exit 0 }
    exit 2
} catch {
    Write-Res "error $step line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
