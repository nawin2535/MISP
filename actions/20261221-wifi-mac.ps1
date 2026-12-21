<#
ปิด "Random hardware addresses" ของ Wi-Fi หน่วยงาน (SSID เดียว ; Wi-Fi อื่นของผู้ใช้ไม่แตะ) + เฝ้าไม่ให้กลับมาเปิด
repo นี้เป็น public: ไม่มีชื่อ SSID (เก็บเป็น SHA256) / MAC / ชื่อเครื่อง ; เป้ารายเครื่องใช้ agent ID
- รอบ 10:00 (Daily): เครื่องใน $EnforceAgents = ปิด + ลง task เฝ้า ; ที่เหลือ = รายงานอย่างเดียว (ramp -> $EnforceAll = $true)
- task เฝ้า (-Watch): ทำงานในเครื่องทุกครั้งที่ต่อ SSID นี้สำเร็จ (event 8001) + ตอน logon ไม่ต้องมี internet
- ถอยเอง: ก่อนปิดเคยมี IP แต่ปิดแล้วไม่ได้ IP -> คืน profile เดิม แล้วพัก $HoldDays วัน
- กันวน: แก้ไม่เกิน $MaxFix ครั้ง / $FixHours ชม.
ผล 1 บรรทัด: mode= rnd=<ค่าใน profile> live=<กำลังใช้ MAC สุ่ม> mac=<MAC จริง> st=<ok|fixed|wait|noip|held|capped|still|report> n24=<แก้ใน 24 ชม.> why=<ครั้งล่าสุด>
event (Application, source SSJMUK-WifiMac): 4201 Warning ปิดให้แล้ว / 4202 Error ถอยกลับ / 4203 Warning แก้แล้วไม่หาย หรือเกินโควตา
exit: 0 ปกติ ; 3 held / capped / still / รอบรายงานเจอเปิดอยู่ (ขึ้น WARN ที่การ์ด) ; 1 error
#>
param([string]$ResultPath, [string]$BackupDir, [switch]$Watch)
$ErrorActionPreference = 'Stop'
$SsidHash      = 'EAFB69915F5B93E2540D832B6E871EDE1373B0466A4E47C97356CA3B94C4C290'
$EnforceAll    = $false
$EnforceAgents = @('011', '024', '027', '033', '052')
$LaterAgents   = @('028', '049', '050', '060', '067', '111')   # reserve ด้วย MAC สุ่ม: ตัวเฝ้าสลับเป็น MAC จริงเฉพาะตอน MAC สุ่มไม่ได้ IP แล้ว (= FortiGate เปลี่ยนแล้ว)
$MaxFix = 3; $FixHours = 6; $HoldDays = 7; $WaitIpSec = 45; $WaitNewSec = 75   # FortiGate รับ reservation ใหม่ช้า 45 วิไม่พอ (เจอจริง)
$TaskName = 'SSJMUK Wi-Fi MAC'; $TaskVersion = 'v1 2026-12-21'; $Source = 'SSJMUK-WifiMac'
$WlanLog  = 'Microsoft-Windows-WLAN-AutoConfig/Operational'
$Ns3      = 'http://www.microsoft.com/networking/WLAN/profile/v3'
$Scope    = 'all'
$Inv      = [Globalization.CultureInfo]::InvariantCulture

function Get-AgentId {
    $k = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent\client.keys'
    if (Test-Path -LiteralPath $k) { "$(Get-Content -LiteralPath $k -TotalCount 1)".Split(' ')[0] }
}
function Invoke-Netsh([string[]]$A) { & "$env:SystemRoot\System32\netsh.exe" @A | Out-Null; $LASTEXITCODE }
function Invoke-Ipconfig([string[]]$A) { & "$env:SystemRoot\System32\ipconfig.exe" @A | Out-Null }
function Format-Mac([string]$M) { ($M -replace '[^0-9A-Fa-f]').ToUpper() }
function Get-WifiAdapters {
    foreach ($n in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.NdisPhysicalMedium -eq 9 })) {
        [pscustomobject]@{ Name = $n.Name; Guid = "$($n.InterfaceGuid)"; Up = ($n.Status -eq 'Up')
                           Cur = (Format-Mac $n.MacAddress); Perm = (Format-Mac $n.PermanentAddress) }
    }
}
# มี gateway + IP ที่ไม่ใช่ 169.254 = ได้ IP จริง
function Test-HasIp([string]$IfName) {
    # การ์ดกำลังต่อใหม่ = cmdlet นี้ throw แม้สั่ง SilentlyContinue (เจอจริงที่เครื่องแรก) -> ถือว่ายังไม่มี IP ไม่งั้นข้ามขั้นถอยกลับ
    try { $c = Get-NetIPConfiguration -InterfaceAlias $IfName -ErrorAction SilentlyContinue } catch { return $false }
    [bool]($c -and $c.IPv4DefaultGateway -and @($c.IPv4Address | Where-Object { $_.IPAddress -notlike '169.254.*' }).Count)
}
function Get-ConnectedSsid([string]$Guid) {
    foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = $WlanLog; Id = 8001 } -MaxEvents 20 -ErrorAction SilentlyContinue)) {
        $d = @{}; foreach ($x in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$x.Name] = $x.'#text' }
        if ($d.InterfaceGuid -eq $Guid) { return $d.SSID }
    }
}
function Write-Ev([int]$Id, [string]$Type, [string]$Msg) {
    try {
        if (-not [Diagnostics.EventLog]::SourceExists($Source)) { New-EventLog -LogName Application -Source $Source }
        Write-EventLog -LogName Application -Source $Source -EventId $Id -EntryType $Type -Message $Msg
    } catch { }
}
function Test-Ssid([string]$S) {
    $h = [Security.Cryptography.SHA256]::Create()
    ([BitConverter]::ToString($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($S))) -replace '-') -eq $SsidHash
}

# ---- profile : export ไม่ใช้ key=clear (รหัส Wi-Fi อื่นยังเข้ารหัสอยู่) แล้วลบโฟลเดอร์ทันที
function Get-OrgProfile([string]$IfName) {
    $d = Join-Path $BackupDir "wx-$PID"
    New-Item -ItemType Directory -Path $d -Force | Out-Null
    try {
        [void](Invoke-Netsh @('wlan', 'export', 'profile', "folder=$d", "interface=$IfName"))
        foreach ($f in @(Get-ChildItem -LiteralPath $d -Filter *.xml)) {
            $x = New-Object Xml.XmlDocument; $x.PreserveWhitespace = $true; $x.Load($f.FullName)
            $s = "$($x.SelectSingleNode("//*[local-name()='SSID']/*[local-name()='name']").InnerText)"
            if ($s -and (Test-Ssid $s)) {
                return [pscustomobject]@{ Name = $x.DocumentElement.SelectSingleNode("*[local-name()='name']").InnerText; Ssid = $s; Xml = $x }
            }
        }
    } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
}
function Get-XVal($X, [string]$N) { $e = $X.SelectSingleNode("//*[local-name()='MacRandomization']/*[local-name()='$N']"); if ($e) { $e.InnerText.Trim().ToLower() } }
function Get-Flag($P) {
    if ((Get-XVal $P.Xml 'enableRandomization') -in 'true', '1' -or (Get-XVal $P.Xml 'randomizeEveryday') -in 'true', '1') { return '1' }
    if ($null -eq (Get-XVal $P.Xml 'enableRandomization')) { 'unset' } else { '0' }
}
function Set-XmlOff($X) {
    $m = $X.SelectSingleNode("//*[local-name()='MacRandomization']")
    if (-not $m) { $m = $X.DocumentElement.AppendChild($X.CreateElement('MacRandomization', $Ns3)) }
    $e = $m.SelectSingleNode("*[local-name()='enableRandomization']")
    if (-not $e) { $e = $m.PrependChild($X.CreateElement('enableRandomization', $Ns3)) }
    $e.InnerText = 'false'
    $r = $m.SelectSingleNode("*[local-name()='randomizeEveryday']"); if ($r) { $r.InnerText = 'false' }
}
function Import-Profile([string]$Text, [string]$IfName) {
    $f = Join-Path $BackupDir "wp-$PID.xml"
    try {
        [IO.File]::WriteAllText($f, $Text, (New-Object Text.UTF8Encoding $false))
        (Invoke-Netsh @('wlan', 'add', 'profile', "filename=$f", "interface=$IfName", "user=$Scope")) -eq 0
    } finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
}

# ---- state (โฟลเดอร์ใต้ Program Files ผู้ใช้ทั่วไปเขียนไม่ได้)
function Get-St { $f = Join-Path $BackupDir 'wifi-mac.json'; if (Test-Path -LiteralPath $f) { try { return (Get-Content -Raw -LiteralPath $f | ConvertFrom-Json) } catch { } }; [pscustomobject]@{ seed = ''; hold = ''; why = ''; fixes = @() } }
function Save-St($S) { Set-Content -LiteralPath (Join-Path $BackupDir 'wifi-mac.json') -Value ($S | ConvertTo-Json -Compress) -Encoding ascii }
function Get-Recent($S, [int]$Hours) { @(@($S.fixes) | Where-Object { $_ -and [datetime]::ParseExact($_, 's', $Inv) -gt (Get-Date).AddHours(-$Hours) }) }

# release ก่อนตัด: ไม่งั้น Windows ใช้ IP เดิมจาก lease ค้างต่อจนหมดอายุ = ตัดสินว่า "ได้ IP" ผิด
function Reset-Wifi($A, $P, [int]$Sec = $WaitIpSec) {
    Invoke-Ipconfig @('/release', $A.Name)
    [void](Invoke-Netsh @('wlan', 'disconnect', "interface=$($A.Name)"))
    Start-Sleep -Seconds 3
    [void](Invoke-Netsh @('wlan', 'connect', "name=$($P.Name)", "ssid=$($P.Ssid)", "interface=$($A.Name)"))
    for ($i = 0; $i -lt $Sec; $i += 3) { Start-Sleep -Seconds 3; if (Test-HasIp $A.Name) { return $true } }
    $false
}
# Realtek สุ่มเฉพาะ byte ท้าย ไม่ตั้ง local bit
function Get-Live($A) { $A.Up -and $A.Perm -and $A.Cur -ne $A.Perm -and ($A.Cur -match '^.[26AE]' -or $A.Cur.Substring(0, 10) -eq $A.Perm.Substring(0, 10)) }

function Invoke-Adapter($A, [bool]$Enforce, [bool]$OnlyNoIp) {
    $P = Get-OrgProfile $A.Name
    if (-not $P) { return @{ St = 'noprofile'; Flag = '-'; Live = 0; Mac = $A.Perm } }
    $conn = $A.Up -and (Get-ConnectedSsid $A.Guid) -eq $P.Ssid
    $live = $conn -and (Get-Live $A)
    $flag = Get-Flag $P
    $r = @{ St = 'ok'; Flag = $flag; Live = [int]$live; Mac = $A.Perm; Ssid = $P.Ssid }
    $S = Get-St; $seed = "$(Get-XVal $P.Xml 'randomizationSeed')"
    if ($flag -eq '0' -or ($flag -eq 'unset' -and -not $live)) {
        if ($live) { $r.St = if ($Enforce) { 'still' } else { 'report' } }
        elseif ($Enforce -and ($S.seed -ne $seed -or ($S.hold -and $conn -and (Test-HasIp $A.Name)))) { $S.seed = $seed; if ($conn -and (Test-HasIp $A.Name)) { $S.hold = '' }; Save-St $S }
        return $r
    }
    if (-not $Enforce) { $r.St = 'report'; return $r }
    if ($S.hold -and [datetime]::ParseExact($S.hold, 's', $Inv) -gt (Get-Date).AddDays(-$HoldDays)) { $r.St = 'held'; return $r }
    $recent = Get-Recent $S $FixHours
    if ($recent.Count -ge $MaxFix) { $r.St = 'capped'; Write-Ev 4203 Warning "random MAC on again, $($recent.Count) fixes in $FixHours h - no action"; return $r }
    # seed เดิม = มีคนเปิดสวิตช์ ; seed ใหม่ = ลืมเครือข่ายแล้วต่อใหม่ / profile ถูกสร้างใหม่ (ข้อสันนิษฐานจากพฤติกรรม Windows)
    $why = if (-not $S.seed) { 'first-run' } elseif ($S.seed -eq $seed) { 'switched-on' } else { 'new-profile' }
    $orig = $P.Xml.OuterXml
    # event 8001 มาก่อนได้ IP จาก DHCP: รอก่อนตัดสินว่าเดิมใช้ไม่ได้ ไม่งั้นเครื่องที่ใช้ได้อยู่จะไม่ถูกถอยกลับ
    $had = $false
    if ($conn) { for ($i = 0; $i -lt $WaitIpSec -and -not ($had = Test-HasIp $A.Name); $i += 3) { Start-Sleep -Seconds 3 } }
    if ($OnlyNoIp -and ($had -or -not $conn)) { $r.St = 'wait'; return $r }
    Set-XmlOff $P.Xml
    if (-not (Import-Profile $P.Xml.OuterXml $A.Name)) { throw 'netsh add profile failed' }
    $chk = Get-OrgProfile $A.Name
    if (-not $chk -or (Get-Flag $chk) -ne '0') { throw 'profile still random after import' }
    $S.seed = "$(Get-XVal $chk.Xml 'randomizationSeed')"; $S.why = $why
    $S.fixes = @(Get-Recent $S 48) + (Get-Date).ToString('s', $Inv); Save-St $S
    $r.Flag = '0'; $r.St = 'fixed'
    if ($conn) {
        $ip = Reset-Wifi $A $P $WaitNewSec
        # OnlyNoIp: ไม่ได้ IP ทั้งสอง MAC = DHCP ล่ม ไม่ใช่เรื่อง reservation -> คืนค่า แต่ไม่พัก (โควตา $MaxFix คุมอยู่)
        if (($had -or $OnlyNoIp) -and -not $ip) {
            if (-not (Import-Profile $orig $A.Name)) { throw 'restore profile failed' }
            [void](Reset-Wifi $A $P)
            if ($had) { $S.hold = (Get-Date).ToString('s', $Inv); Save-St $S }
            Write-Ev 4202 Error "no IP with hardware MAC $($A.Perm) - restored previous profile, retry $(if ($had) { "after $HoldDays days" } else { 'on next connect' }) (why=$why)"
            $r.St = if ($had) { 'held' } else { 'noip' }; $r.Flag = $flag; return $r
        }
        if (-not $ip) { $r.St = 'noip' }
        $r.Live = 0
    }
    Write-Ev 4201 Warning "random MAC turned off (why=$why, connected=$([int]$conn), ip=$([int][bool]$ip), hardware MAC $($A.Perm))"
    $r
}

# ---- task เฝ้า : ชื่อ SSID ใส่ในตัวกรองของ task บนเครื่องเท่านั้น
function New-TaskParts([string]$Ssid) {
    $ps = Join-Path $PSHOME 'powershell.exe'
    $act = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`" -Watch -BackupDir `"$BackupDir`""
    $cls = Get-CimClass -Namespace 'Root/Microsoft/Windows/TaskScheduler' -ClassName MSFT_TaskEventTrigger
    $ev = New-CimInstance -CimClass $cls -ClientOnly
    $ev.Enabled = $true; $ev.Delay = 'PT5S'
    $flt = if ($Ssid -match '^[\w .-]+$') { " and *[EventData[Data[@Name='SSID']='$Ssid']]" }
    $ev.Subscription = "<QueryList><Query Id=`"0`" Path=`"$WlanLog`"><Select Path=`"$WlanLog`">*[System[(EventID=8001)]]$flt</Select></Query></QueryList>"
    $logon = New-ScheduledTaskTrigger -AtLogOn; $logon.Delay = 'PT1M'
    @{ Action = $act; Trigger = @($ev, $logon); Description = "SSJMUK Wi-Fi MAC $TaskVersion"
       Settings = (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 5))
       Principal = (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest) }
}
function Sync-Task([bool]$Want, [string]$Ssid) {
    $cur = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $Want) { if ($cur) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false; return 'removed' }; return '-' }
    $p = New-TaskParts $Ssid
    if ($cur -and $cur.Description -eq $p.Description -and "$($cur.Actions[0].Arguments)" -eq $p.Action.Arguments -and
        "$($cur.Triggers.Subscription)".Trim() -eq $p.Trigger[0].Subscription) { return $(if ($cur.State -eq 'Disabled') { 'disabled' } else { 'ok' }) }
    Register-ScheduledTask -TaskName $TaskName -Action $p.Action -Trigger $p.Trigger -Settings $p.Settings -Principal $p.Principal -Description $p.Description -Force | Out-Null
    'installed'
}

function Invoke-WifiMac {
    $id = Get-AgentId
    $later = $id -in $LaterAgents
    $enforce = $Watch -or $id -in $EnforceAgents -or ($EnforceAll -and $id -notin $LaterAgents)
    $ads = @(Get-WifiAdapters)
    if (-not $ads.Count) { return @{ Text = 'w=0'; Code = 0 } }
    $code = 0; $ssid = ''
    $txt = @(foreach ($a in $ads) {
        $r = Invoke-Adapter $a $enforce $later
        if ($r.Ssid) { $ssid = $r.Ssid }
        if ($r.St -in 'held', 'capped', 'still' -or ($r.St -eq 'report' -and $r.Flag -eq '1')) { $code = 3 }
        "rnd=$($r.Flag) live=$($r.Live) mac=$($r.Mac) st=$($r.St)"
    }) -join ' | '
    if ($Watch) { return @{ Text = $txt; Code = $code } }
    $task = Sync-Task (($enforce -or $later) -and [bool]$ssid) $ssid
    if ($task -eq 'disabled') { $code = 3 }
    $log = Get-WinEvent -ListLog $WlanLog -ErrorAction SilentlyContinue
    $S = Get-St; $n = (Get-Recent $S 24).Count
    @{ Text = "mode=$(if ($enforce) { 'on' } else { 'report' }) $txt task=$task n24=$n$(if ($n) { " why=$($S.why)" })$(if (-not $log -or -not $log.IsEnabled) { ' wlanlog=off' })"; Code = $code }
}

if (-not $ResultPath -and -not $Watch) { return }
$mx = New-Object Threading.Mutex($false, 'Global\SSJMUK-WifiMac'); $got = $false
try {
    try { $got = $mx.WaitOne(120000) } catch [Threading.AbandonedMutexException] { $got = $true }
    if (-not $got) { throw 'busy' }
    $o = Invoke-WifiMac
} catch {
    $o = @{ Text = "FAIL $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"; Code = 1 }
    if ($Watch) { Write-Ev 4203 Warning $o.Text }
} finally { if ($got) { $mx.ReleaseMutex() } }
if ($ResultPath) { Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $o.Text }
exit $o.Code
