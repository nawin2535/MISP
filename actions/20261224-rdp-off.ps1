<#
ปิด Remote Desktop บนเครื่องที่ไม่มีใครใช้ (หน่วยงานใช้ VNC ; user อนุมัติ 24 ธ.ค. 69)
ผล 1 บรรทัด ASCII: <off|inuse|undo> deny=<ก่อน>-><หลัง> fw=<จำนวน rule ที่ปิด> listen=<y|n> use30d=<ครั้งที่มีคนต่อเข้ามาใน 30 วัน|?> log=<log ย้อนได้กี่วัน>d
พบการใช้จริงใน 30 วัน หรือมี session ค้างอยู่ = ไม่ปิด รายงาน inuse (exit 2) ให้คนตัดสิน
ไม่แตะ VNC ; ไม่พิมพ์ชื่อผู้ใช้ / IP ต้นทาง
undo = เปลี่ยน $Mode เป็น 'undo' : คืนค่า deny และ rule เฉพาะที่เราปิด (จดใน BackupDir)
#>
param([string]$ResultPath, [string]$BackupDir, [string]$Key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server', [switch]$Fake, [int]$FakeUse = 0)
$ErrorActionPreference = 'Stop'
$Mode = 'off'
$Save = Join-Path $BackupDir 'rdp-off.txt'
$script:LogDays = '?'

function Get-Use {
    if ($Fake) { return $FakeUse }
    # 21 / 25 = login / ต่อกลับ ; Address ที่ไม่ใช่ LOCAL = มาทาง RDP
    $ln = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
    try {
        # log ปิด / ว่าง = ไม่รู้ ไม่ใช่ "ไม่มีคนใช้"
        if (-not (Get-WinEvent -ListLog $ln).IsEnabled) { return -1 }
        $script:LogDays = [int]((Get-Date) - (Get-WinEvent -LogName $ln -MaxEvents 1 -Oldest).TimeCreated).TotalDays
    } catch { return -1 }
    try {
        $e = @(Get-WinEvent -FilterHashtable @{ LogName = $ln; Id = 21, 25; StartTime = (Get-Date).AddDays(-30) } -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return 0 }
        return -1
    }
    @($e | Where-Object { $a = ([xml]$_.ToXml()).Event.UserData.EventXML.Address; $a -and $a -notin 'LOCAL', '::1', '127.0.0.1' }).Count
}
function Test-Listen {
    if ($Fake) { return $false }
    [bool](Get-NetTCPConnection -State Listen -LocalPort 3389 -ErrorAction SilentlyContinue)
}
function Get-RdpRule { if ($Fake) { @() } else { @(Get-NetFirewallRule -Name 'RemoteDesktop-*' -ErrorAction SilentlyContinue) } }

try {
    $old = [int](Get-ItemProperty -LiteralPath $Key).fDenyTSConnections
    if ($Mode -eq 'undo') {
        $n = 0
        if (Test-Path -LiteralPath $Save) {
            $l = @(Get-Content -LiteralPath $Save)
            foreach ($r in @($l | Select-Object -Skip 1)) { Enable-NetFirewallRule -Name $r; $n++ }
            Set-ItemProperty -LiteralPath $Key -Name fDenyTSConnections -Value ([int]$l[0]) -Type DWord
            Remove-Item -LiteralPath $Save
        }
        $now = [int](Get-ItemProperty -LiteralPath $Key).fDenyTSConnections
        Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "undo deny=$old->$now fw=$n"
        exit 0
    }
    $use = Get-Use
    $live = if ($Fake) { 0 } else { @(Get-NetTCPConnection -State Established -LocalPort 3389 -ErrorAction SilentlyContinue).Count }
    $u = if ($use -lt 0) { '?' } else { "$use" }
    if ($use -ne 0 -or $live) {
        Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "inuse deny=$old->$old fw=0 listen=$(if (Test-Listen) { 'y' } else { 'n' }) use30d=$u log=$($script:LogDays)d live=$live"
        exit 2
    }
    $rules = @(Get-RdpRule | Where-Object { $_.Enabled -eq 'True' })
    if (-not (Test-Path -LiteralPath $Save)) { Set-Content -LiteralPath $Save -Encoding ascii -Value (@("$old") + @($rules | ForEach-Object { $_.Name })) }
    Set-ItemProperty -LiteralPath $Key -Name fDenyTSConnections -Value 1 -Type DWord
    foreach ($r in $rules) { Disable-NetFirewallRule -Name $r.Name }
    $li = $true
    foreach ($i in 1..6) { $li = Test-Listen; if (-not $li) { break }; Start-Sleep -Seconds 5 }
    $now = [int](Get-ItemProperty -LiteralPath $Key).fDenyTSConnections
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "off deny=$old->$now fw=$($rules.Count) listen=$(if ($li) { 'y' } else { 'n' }) use30d=$u log=$($script:LogDays)d"
    if ($now -ne 1 -or $li) { exit 2 }
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
