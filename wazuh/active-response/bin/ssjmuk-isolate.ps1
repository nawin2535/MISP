# ssjmuk-isolate.ps1 - กักเครื่องทั้งเครื่องด้วย Windows Firewall (Wi-Fi containment A4 ; user อนุมัติ 6 ธ.ค. 2569)
#
# คนสั่งรายเคสเท่านั้น (malware ที่ลามได้) : ห้ามผูกกับ rules_id / action-script.bat
# (คนละเรื่องกับ AR บล็อกราย IoC ที่ตัดออกใน v38 ; smoke ar-isolate-smoke.ps1 กันไว้)
#
# สั่งจาก manager : sudo ssjmuk-isolate.py <agent_id> isolate|release|status|plan
#   (-> AR "!ssjmuk-isolate.cmd" extra_args[0] = action ; ไม่มี timeout = ไม่ปลดเอง)
# สั่งที่เครื่อง (VNC / หน้าเครื่อง ; ทางสำรองเมื่อ agent ต่อ manager ไม่ได้) - PowerShell Run as Administrator :
#   powershell -ExecutionPolicy Bypass -File "C:\Program Files (x86)\ossec-agent\active-response\bin\ssjmuk-isolate.ps1" -Action release
#
# วิธีกัก: Block rule ขาเข้า + ขาออก ที่ RemoteAddress = IPv4 ทุกช่วงยกเว้น IP ที่ต้องใช้ + IPv6 ทั้งหมด
# (Block ชนะ Allow ทุก rule เดิม เช่น File and Printer Sharing ; แค่ตั้ง default block ไม่พอ)
# IP ที่ยกเว้นยังถูกบล็อกทุก port / ICMP ยกเว้นที่ต้องใช้ (ยกเว้นทั้ง IP = เครื่องที่ติดยิง SMB ไปเครื่อง admin ได้) :
#   ขาออก manager TCP/UDP port จาก ossec.conf + 1515 (enroll)
#   ขาออก DHCP server + 255.255.255.255 UDP 67 ; ขาเข้าจาก DHCP server UDP 68 (lease หมด = หลุด IP = ปลดทางไกลไม่ได้)
#   ขาออก DNS server TCP/UDP 53 (manager ใน ossec.conf เป็นชื่อ host : agent ต่อใหม่ / reboot ต้อง resolve)
#   ขาเข้าจากเครื่อง helpdesk TCP port VNC (อ่านจาก rule 'SSJMUK VNC helpdesk') เพื่อเข้าไปเก็บหลักฐาน / ถอน
# อ่านค่าจากเครื่องตอนรัน (repo นี้ public ห้ามฝัง IP) ; ไม่ยกเว้น file server (เป้าลามที่แย่ที่สุด)
#
# กันมัลแวร์ปิดการกัก (ผู้ใช้ฟลีตเป็น local admin ; user สั่ง 7 ธ.ค. 2569) :
#   guard  = task SYSTEM ทุก 1 นาที (ลงตอน isolate ถอนตอน release) ซ่อมเฉพาะส่วนที่ถูกแก้ : profile ปิด (Active/Persistent) ,
#            policy EnableFirewall=0 ที่โผล่หลังกัก , MpsSvc , rule ของเราหาย/ถูกปิด/เปลี่ยนเป็น Allow -> TAMPER (110114)
#   verify = manager สั่งทุก 5 นาทีตอนเครื่องถูกกัก (ssjmuk-isolate.py --watch) : ซ่อมแบบเดียวกัน + ลง task guard คืนถ้าถูกลบ
#   ทั้งสองไม่กักใหม่เอง (ไม่มีสถานะกัก = guard เงียบ , verify แจ้ง FAIL) ; ซ่อมไม่ได้ = FAIL -> กักที่ AP (A2/A3)
#   ddoff  = ปิดฉุกเฉิน default-deny (dd_switch.py off บน manager) : ลบเฉพาะ rule 'SSJMUK Isolate Unknown' ไม่แตะการกัก
#   log TAMPER / FAIL ไม่เกิน 1 บรรทัดต่อ 10 นาทีต่อชนิด พร้อม n= จำนวนที่เกิดในช่วงนั้น (กันการ์ด Discord ท่วมทุกนาที)
#   ไม่ตรวจ address/port ของ rule (Windows แปลงรูปแบบ ; ยังไม่มีการทดสอบแบบ elevated) = ช่องที่รู้อยู่
param(
    [ValidateSet('', 'isolate', 'release', 'status', 'plan', 'guard', 'verify', 'ddoff')][string]$Action = '',
    [string]$ManagerIp = ''
)

$ErrorActionPreference = 'Stop'
$Group    = 'SSJMUK-ISOLATE'
$RegPath  = 'HKLM:\SOFTWARE\SSJMUK\Isolate'
$AgentDir = "${env:ProgramFiles(x86)}\ossec-agent"
$LogFile  = Join-Path $AgentDir 'active-response\active-responses.log'
$VncRule  = 'SSJMUK VNC helpdesk'
$DdRule   = 'SSJMUK Isolate Unknown'
# IPv6 ทั้งหมดต้องเขียนเป็นช่วง : New-NetFirewallRule ไม่รับ '::/0' (prefix ยาว 0 = invalid ; e2e 7 ธ.ค. 2569 rule V6 ล้ม)
$V6All    = '::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
$Inv      = [Globalization.CultureInfo]::InvariantCulture
$TaskName = 'SSJMUK Isolate Guard'
$AlertPath = 'HKLM:\SOFTWARE\SSJMUK\IsolateAlert'
$LockName = 'Global\SSJMUK-ISOLATE'
$AlertGapMin = 10

function Write-IsoLog([string]$Msg) {
    # ASCII อย่างเดียว ; ไม่มีชื่อเครื่อง/ผู้ใช้ (agent id มีใน alert อยู่แล้ว) ; Out-File -Append = วิธีเดียวกับ block-malicious ที่เขียนได้จริงตอน agent ถือไฟล์
    $line = '{0} ssjmuk-isolate: {1}' -f (Get-Date).ToString('yyyy/MM/dd HH:mm:ss', $Inv), ($Msg -replace '[^\x20-\x7E]', '?')
    Write-Host $line
    try { $line | Out-File -FilePath $LogFile -Append -Encoding ascii } catch {}
}

function Get-ArAction {
    # AR ส่ง JSON บรรทัดเดียวทาง stdin ; command 'delete' = Wazuh สั่งย้อน (เราไม่ใช้ timeout) -> ไม่ทำอะไร
    if (-not [Console]::IsInputRedirected) { return '' }
    $raw = ''
    try { [Console]::InputEncoding = [Text.Encoding]::UTF8; $raw = Read-Host } catch {}
    if ([string]::IsNullOrWhiteSpace($raw)) { return '' }
    try { $j = $raw | ConvertFrom-Json } catch { return '' }
    if ("$($j.command)" -eq 'delete') { return '' }
    $a = @($j.parameters.extra_args)
    if ($a.Count -lt 1) { return '' }
    "$($a[0])".Trim().ToLowerInvariant()
}

function Test-Ipv4([string]$Ip) {
    $x = $null
    ($Ip -match '^\d{1,3}(\.\d{1,3}){3}$') -and [Net.IPAddress]::TryParse($Ip, [ref]$x)
}

function ConvertTo-IpNum([string]$Ip) {
    $b = ([Net.IPAddress]::Parse($Ip)).GetAddressBytes()
    [int64]$b[0] * 16777216 + [int64]$b[1] * 65536 + [int64]$b[2] * 256 + [int64]$b[3]
}

function ConvertFrom-IpNum([int64]$N) {
    '{0}.{1}.{2}.{3}' -f (($N -shr 24) -band 255), (($N -shr 16) -band 255), (($N -shr 8) -band 255), ($N -band 255)
}

function Get-ComplementRanges([string[]]$Exclude) {
    $nums = @($Exclude | Where-Object { $_ } | ForEach-Object { ConvertTo-IpNum $_ } | Sort-Object -Unique)
    $out = New-Object System.Collections.Generic.List[string]
    $start = [int64]0
    foreach ($n in $nums) {
        if ($n -gt $start) { $out.Add(('{0}-{1}' -f (ConvertFrom-IpNum $start), (ConvertFrom-IpNum ($n - 1)))) }
        $start = $n + 1
    }
    if ($start -le 4294967295) { $out.Add(('{0}-255.255.255.255' -f (ConvertFrom-IpNum $start))) }
    , $out.ToArray()
}

function Get-PortComplement([int[]]$Allow) {
    # port ที่ต้องบล็อก = ทุก port ยกเว้น $Allow ; ไม่มี port ที่อนุญาต = 'Any'
    $ports = @($Allow | Where-Object { $_ -ge 1 -and $_ -le 65535 } | Sort-Object -Unique)
    if (-not $ports.Count) { return , @('Any') }
    $out = New-Object System.Collections.Generic.List[string]
    $start = 1
    foreach ($p in $ports) {
        if ($p -gt $start) { $out.Add($(if ($p - 1 -eq $start) { "$start" } else { "$start-$($p - 1)" })) }
        $start = $p + 1
    }
    if ($start -le 65535) { $out.Add($(if ($start -eq 65535) { '65535' } else { "$start-65535" })) }
    , $out.ToArray()
}

function Get-Allow($P) {
    # สิ่งที่ยังต้องผ่านได้ตอนกัก (Dir / Ip / Proto / Port ; ขาเข้า = local port , ขาออก = remote port)
    $a = New-Object System.Collections.Generic.List[object]
    foreach ($ip in @($P.Manager)) { foreach ($port in @($P.MgrPorts)) { foreach ($pr in 'TCP', 'UDP') {
        $a.Add([pscustomobject]@{ Dir = 'Outbound'; Ip = $ip; Proto = $pr; Port = [int]$port }) } } }
    foreach ($ip in @($P.Dhcp)) {
        $a.Add([pscustomobject]@{ Dir = 'Outbound'; Ip = $ip; Proto = 'UDP'; Port = 67 })
        if ($ip -ne '255.255.255.255') { $a.Add([pscustomobject]@{ Dir = 'Inbound'; Ip = $ip; Proto = 'UDP'; Port = 68 }) }
    }
    foreach ($ip in @($P.Dns)) { foreach ($pr in 'TCP', 'UDP') {
        $a.Add([pscustomobject]@{ Dir = 'Outbound'; Ip = $ip; Proto = $pr; Port = 53 }) } }
    if ([int]$P.VncPort -gt 0) {
        foreach ($ip in @($P.Helpdesk)) { $a.Add([pscustomobject]@{ Dir = 'Inbound'; Ip = $ip; Proto = 'TCP'; Port = [int]$P.VncPort }) }
    }
    , $a.ToArray()
}

function Get-RuleSet($P) {
    # ชุด rule ทั้งหมด (ไม่แตะระบบ ; smoke เรียกตรง) : base ต่อทิศ + ต่อกลุ่ม IP ที่ยกเว้น บล็อก TCP/UDP port ที่เหลือ + ICMP
    $allow = Get-Allow $P
    $specs = New-Object System.Collections.Generic.List[object]
    foreach ($dir in 'Inbound', 'Outbound') {
        $tag = if ($dir -eq 'Inbound') { 'IN' } else { 'OUT' }
        $pf = if ($dir -eq 'Inbound') { 'LocalPort' } else { 'RemotePort' }
        $d = @($allow | Where-Object { $_.Dir -eq $dir })
        $ips = @($d | ForEach-Object { $_.Ip } | Sort-Object -Unique)
        $specs.Add([pscustomobject]@{ Name = "$Group-V4-$tag"; Dir = $dir; Proto = 'Any'; Remote = (Get-ComplementRanges $ips); PortField = ''; Ports = @() })
        $specs.Add([pscustomobject]@{ Name = "$Group-V6-$tag"; Dir = $dir; Proto = 'Any'; Remote = @($V6All); PortField = ''; Ports = @() })
        $groups = [ordered]@{}
        foreach ($ip in $ips) {
            $tcp = @($d | Where-Object { $_.Ip -eq $ip -and $_.Proto -eq 'TCP' } | ForEach-Object { $_.Port } | Sort-Object -Unique)
            $udp = @($d | Where-Object { $_.Ip -eq $ip -and $_.Proto -eq 'UDP' } | ForEach-Object { $_.Port } | Sort-Object -Unique)
            $key = "t=$($tcp -join ',');u=$($udp -join ',')"
            if (-not $groups.Contains($key)) { $groups[$key] = [pscustomobject]@{ Tcp = $tcp; Udp = $udp; Ips = (New-Object System.Collections.Generic.List[string]) } }
            $groups[$key].Ips.Add($ip)
        }
        $i = 0
        foreach ($g in $groups.Values) {
            $i++
            $r = $g.Ips.ToArray()
            $specs.Add([pscustomobject]@{ Name = "$Group-X$i-$tag-TCP"; Dir = $dir; Proto = 'TCP'; Remote = $r; PortField = $pf; Ports = (Get-PortComplement $g.Tcp) })
            $specs.Add([pscustomobject]@{ Name = "$Group-X$i-$tag-UDP"; Dir = $dir; Proto = 'UDP'; Remote = $r; PortField = $pf; Ports = (Get-PortComplement $g.Udp) })
            $specs.Add([pscustomobject]@{ Name = "$Group-X$i-$tag-ICMP"; Dir = $dir; Proto = 'ICMPv4'; Remote = $r; PortField = ''; Ports = @() })
        }
    }
    , $specs.ToArray()
}

function Get-ManagerIps {
    if ($ManagerIp) { return @($ManagerIp -split '\s*,\s*' | Where-Object { Test-Ipv4 $_ }) }
    $ips = @()
    foreach ($m in [regex]::Matches((Get-ClientConf), '<address>\s*([^<\s]+)\s*</address>')) {
        $h = $m.Groups[1].Value
        if (Test-Ipv4 $h) { $ips += $h; continue }
        try {
            $ips += @([Net.Dns]::GetHostAddresses($h) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { "$_" })
        } catch { Write-IsoLog "WARN resolve manager host failed" }
    }
    @($ips | Sort-Object -Unique)
}

function Get-ClientConf {
    try { [regex]::Match([IO.File]::ReadAllText((Join-Path $AgentDir 'ossec.conf')), '(?s)<client>.*?</client>').Value } catch { '' }
}

function Get-ManagerPorts {
    $p = @([regex]::Matches((Get-ClientConf), '<port>\s*(\d+)\s*</port>') | ForEach-Object { [int]$_.Groups[1].Value })
    if (-not $p.Count) { $p = @(1514) }
    @(($p + 1515) | Sort-Object -Unique)
}

function Get-Helpdesk {
    $r = Get-NetFirewallRule -DisplayName $VncRule -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $r) { return [pscustomobject]@{ Ips = @(); Port = 0 } }
    $ips = @(@(($r | Get-NetFirewallAddressFilter).RemoteAddress) | Where-Object { Test-Ipv4 $_ } | Sort-Object -Unique)
    $port = 0
    [void][int]::TryParse("$(@(($r | Get-NetFirewallPortFilter).LocalPort)[0])", [ref]$port)
    [pscustomobject]@{ Ips = $ips; Port = $port }
}

function Get-DhcpIps {
    $a = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True AND DHCPEnabled=True' -ErrorAction SilentlyContinue |
        ForEach-Object { $_.DHCPServer } | Where-Object { $_ -and (Test-Ipv4 $_) })
    @(($a + '255.255.255.255') | Sort-Object -Unique)
}

function Get-DnsIps {
    @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses } |
        Where-Object { (Test-Ipv4 $_) -and $_ -notmatch '^127\.' } | Sort-Object -Unique)
}

function Get-Plan {
    $hd = Get-Helpdesk
    [pscustomobject]@{
        Manager = @(Get-ManagerIps); MgrPorts = @(Get-ManagerPorts)
        Helpdesk = $hd.Ips; VncPort = $hd.Port
        Dhcp = @(Get-DhcpIps); Dns = @(Get-DnsIps)
    }
}

function Get-PolicyOffProfiles {
    # GPO / local policy สั่งปิด firewall = Set-NetFirewallProfile ไม่มีผล (ตรรกะเดียวกับ deploy-vnc.ps1 Get-PolicyOff)
    $keys = @{ Domain = @('DomainProfile'); Private = @('PrivateProfile', 'StandardProfile'); Public = @('PublicProfile', 'StandardProfile') }
    @('Domain', 'Private', 'Public' | Where-Object {
        @($keys[$_] | Where-Object {
            (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$_" -Name EnableFirewall -ErrorAction SilentlyContinue).EnableFirewall -eq 0
        }).Count -gt 0
    })
}

function Get-ActiveOffProfiles {
    @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { -not $_.Enabled } | ForEach-Object { "$($_.Name)" })
}

function Get-ActiveRuleCount {
    @(Get-NetFirewallRule -Group $Group -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' }).Count
}

function Get-PlanSummary($P, $Specs) {
    "mgr={0} mgr_ports={1} helpdesk={2} vnc={3} dhcp={4} dns={5} rules={6}" -f @($P.Manager).Count, (@($P.MgrPorts) -join ','),
        @($P.Helpdesk).Count, [int]([int]$P.VncPort -gt 0), @($P.Dhcp).Count, @($P.Dns).Count, @($Specs).Count
}

function New-IsoRule($S) {
    $a = @{ Name = $S.Name; DisplayName = $S.Name; Group = $Group; Direction = $S.Dir; Action = 'Block'; Profile = 'Any'
            RemoteAddress = @($S.Remote); Enabled = 'True' }
    if ($S.Proto -ne 'Any') { $a.Protocol = $S.Proto }
    if ($S.PortField -and @($S.Ports) -notcontains 'Any') { $a[$S.PortField] = @($S.Ports) }
    New-NetFirewallRule @a | Out-Null
}

function Register-Guard {
    # แบบเดียวกับ spooler-watchdog : daily + repetition 23:59 (ไม่จำกัดใช้ไม่ได้ทุก build) + ตอนบูต ; task เรียก powershell ตรง (ไม่ใช่ลูก powershell = ไม่ชน 92027)
    $act = New-ScheduledTaskAction -Execute (Join-Path $PSHOME 'powershell.exe') `
        -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`" -Action guard"
    $every = New-ScheduledTaskTrigger -Daily -At '00:00'
    $every.Repetition = (New-ScheduledTaskTrigger -Once -At '00:00' -RepetitionInterval (New-TimeSpan -Minutes 1) `
        -RepetitionDuration (New-TimeSpan -Hours 23 -Minutes 59)).Repetition
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
        -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
    $pr = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $TaskName -Action $act -Trigger @((New-ScheduledTaskTrigger -AtStartup), $every) -Settings $set `
        -Principal $pr -Description 'SSJMUK Wi-Fi containment A4 guard (removed on release)' -Force | Out-Null
}

function Get-GuardInfo {
    # สถานะ/อายุรอบล่าสุดของ task (นาที ; -1 = ยังไม่เคยรัน) ให้ verify / STATUS เห็น guard ที่ถูกฆ่า
    $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $t) { return 'missing' }
    $i = $t | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
    $age = if ($i -and $i.LastRunTime -and $i.LastRunTime.Year -gt 2000) { [int]((Get-Date) - $i.LastRunTime).TotalMinutes } else { -1 }
    "$($t.State)/$($age)m"
}

function Get-PersistentOffProfiles {
    # เขียน registry ตรง (เคส 32.100) มีผลตอนบูตถัดไป : Active ยังเปิดแต่ Persistent ปิดแล้ว
    @(Get-NetFirewallProfile -PolicyStore PersistentStore | Where-Object { -not $_.Enabled } | ForEach-Object { "$($_.Name)" })
}

function Remove-PolicyOff {
    # isolate ไม่ยอมกักถ้ามี policy ปิดอยู่ก่อน -> ค่าที่เจอระหว่างกัก = ถูกเขียนหลังกัก
    foreach ($k in 'DomainProfile', 'PrivateProfile', 'PublicProfile', 'StandardProfile') {
        $kp = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$k"
        if ((Get-ItemProperty $kp -Name EnableFirewall -ErrorAction SilentlyContinue).EnableFirewall -eq 0) {
            Remove-ItemProperty $kp -Name EnableFirewall -ErrorAction SilentlyContinue
        }
    }
}

function Test-AlertDue([string]$Last, [datetime]$Now, [int]$GapMin) {
    $t = [datetime]::MinValue
    if (-not [datetime]::TryParseExact($Last, 's', $Inv, [Globalization.DateTimeStyles]::None, [ref]$t)) { return $true }
    ($Now - $t).TotalMinutes -ge $GapMin -or $Now -lt $t
}

function Write-IsoAlert([string]$Result, [string]$Src, [string]$Detail) {
    # 1 บรรทัดต่อ 10 นาทีต่อชนิด ; n = จำนวนครั้งรวมที่ไม่ได้ log ในช่วงก่อน + ครั้งนี้
    # key แยกจากสถานะกัก : verify ที่ไม่เจอสถานะกักก็ต้องถูกจำกัดความถี่ ; ลบตอน isolate ใหม่ / release
    if (-not (Test-Path $AlertPath)) { New-Item -Path $AlertPath -Force | Out-Null }
    $saved = Get-ItemProperty -Path $AlertPath -ErrorAction SilentlyContinue
    $key = "$Result$Src"
    $n = 1 + [int]("0$($saved."Sup$key")" -replace '\D', '')
    if (-not (Test-AlertDue "$($saved."Last$key")" (Get-Date) $AlertGapMin)) {
        Set-ItemProperty -Path $AlertPath -Name "Sup$key" -Value "$n" -Type String
        return
    }
    Write-IsoLog "$Result ${Src}: n=$n $Detail"
    Set-ItemProperty -Path $AlertPath -Name "Last$key" -Value ((Get-Date).ToString('s', $Inv)) -Type String
    Set-ItemProperty -Path $AlertPath -Name "Sup$key" -Value '0' -Type String
}

function Repair-Isolation([bool]$FixTask) {
    # ซ่อมเฉพาะส่วนที่เสีย (ไม่ลบทั้งกลุ่มแล้วสร้างใหม่ = มีช่องโหว่ทุกนาที) ; คืน Result OK / TAMPER / FAIL
    $saved = Get-ItemProperty -Path $RegPath -ErrorAction SilentlyContinue
    # PS 5.1 ConvertFrom-Json คืน array เป็นก้อนเดียว -> @() ได้ 1 ตัว ; foreach แกะทีละ rule
    $specs = @(); if ($saved.Specs) { foreach ($x in ($saved.Specs | ConvertFrom-Json)) { $specs += $x } }
    $fixed = New-Object System.Collections.Generic.List[string]
    $svc = Get-Service MpsSvc -ErrorAction SilentlyContinue
    if ($svc -and ($svc.Status -ne 'Running' -or "$($svc.StartType)" -ne 'Automatic')) {
        $fixed.Add('svc')
        try { Set-Service MpsSvc -StartupType Automatic; Start-Service MpsSvc } catch {}
    }
    $pol = @(Get-PolicyOffProfiles)
    if ($pol.Count) { $fixed.Add("policy:$($pol -join '+')"); Remove-PolicyOff }
    $off = @(@(Get-ActiveOffProfiles) + @(Get-PersistentOffProfiles) | Sort-Object -Unique)
    if ($off.Count) { $fixed.Add("profile:$($off -join '+')"); try { Set-NetFirewallProfile -Profile $off -Enabled True } catch {} }
    $bad = @()
    foreach ($s in $specs) {
        $r = Get-NetFirewallRule -Name $s.Name -ErrorAction SilentlyContinue
        if ($r -and "$($r.Enabled)" -eq 'True' -and "$($r.Action)" -eq 'Block' -and "$($r.Direction)" -eq $s.Dir) { continue }
        $bad += ($s.Name -replace "^$Group-", '')
        try { if ($r) { $r | Remove-NetFirewallRule }; New-IsoRule $s } catch {}
    }
    if ($bad.Count) { $fixed.Add("rules:$($bad -join '+')") }
    $gi = Get-GuardInfo
    if ($FixTask -and $gi -notmatch '^(Ready|Running)/') {
        $fixed.Add("task:$($gi -replace '/.*', '')")
        try { Register-Guard } catch {}
        $gi = Get-GuardInfo
    }
    $rules = Get-ActiveRuleCount
    $still = @(@(Get-ActiveOffProfiles) + @(Get-PolicyOffProfiles) | Sort-Object -Unique)
    $ok = $rules -ge @($specs).Count -and -not $still.Count -and (-not $FixTask -or $gi -match '^(Ready|Running)/')
    $res = if (-not $ok) { 'FAIL' } elseif ($fixed.Count) { 'TAMPER' } else { 'OK' }
    [pscustomobject]@{ Result = $res
        Detail = "fixed=$($fixed -join ',') active=$rules/$(@($specs).Count) profiles_off=$($still -join ',') guard=$gi" }
}

function Invoke-Guard {
    # ไม่มีสถานะกัก = ไม่ได้ถูกกัก (หรือปลดแล้ว) -> เงียบ ไม่กักเอง ; ไม่มี log ทุกนาทีตอนปกติ
    if (-not (Get-ItemProperty -Path $RegPath -ErrorAction SilentlyContinue)) { return 0 }
    $r = Repair-Isolation $false
    if ($r.Result -ne 'OK') {
        $why = if ($r.Result -eq 'FAIL') { ' -> host may be OPEN, block at AP (A2/A3)' } else { ' -> malware with admin may repeat, consider AP block' }
        Write-IsoAlert $r.Result 'guard' ($r.Detail + $why)
    }
    0
}

function Invoke-Verify {
    # manager คิดว่าเครื่องนี้ถูกกัก (ssjmuk-isolate.py --watch) ; ไม่มีสถานะ = ถูกลบ หรือปลดที่เครื่อง -> แจ้ง ไม่กักเอง
    if (-not (Get-ItemProperty -Path $RegPath -ErrorAction SilentlyContinue)) {
        Write-IsoAlert 'FAIL' 'verify' 'manager expects isolation but host has no isolation state (tampered, or released locally -> run ssjmuk-isolate.py <id> forget on manager)'
        return 1
    }
    $r = Repair-Isolation $true
    if ($r.Result -eq 'OK') { Write-IsoLog "STATUS verify: isolated=True $($r.Detail)"; return 0 }
    Write-IsoAlert $r.Result 'verify' $r.Detail
    [int]($r.Result -eq 'FAIL')
}

function Invoke-Isolate {
    $p = Get-Plan
    if (-not @($p.Manager).Count) { Write-IsoLog 'FAIL isolate: manager IP unknown -> no change (cannot release remotely)'; return 1 }
    $pol = @(Get-PolicyOffProfiles)
    if ($pol.Count) { Write-IsoLog "FAIL isolate: firewall off by policy ($($pol -join ',')) -> no change ; use AP block (A2/A3)"; return 1 }
    $specs = Get-RuleSet $p

    if (-not (Get-ItemProperty -Path $RegPath -ErrorAction SilentlyContinue)) {
        # บันทึกสถานะก่อนกักครั้งแรกเท่านั้น (กักซ้ำต้องไม่ทับค่าเดิม ไม่งั้นปลดแล้ว firewall ค้างเปิด)
        New-Item -Path $RegPath -Force | Out-Null
        Remove-Item -Path $AlertPath -Force -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $RegPath -Name PrevOff -Value ((Get-ActiveOffProfiles) -join ',') -Type String
        Set-ItemProperty -Path $RegPath -Name IsolatedAt -Value ((Get-Date).ToString('s', $Inv)) -Type String
    }

    Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    $err = @(); $why = @(); $made = @()
    foreach ($s in $specs) {
        # rule หนึ่งล้มต้องไม่หยุดที่เหลือ (กักบางส่วนดีกว่าไม่กัก) ; รายงาน FAIL ท้าย
        try { New-IsoRule $s; $made += $s } catch { $err += $s.Name; $why += $_.Exception.Message.Trim() }
    }
    # guard ซ่อมเฉพาะ rule ที่สร้างได้จริง (rule ที่ Windows ไม่รับต้องไม่ถูกลองซ้ำทุกนาที)
    Set-ItemProperty -Path $RegPath -Name Specs -Value (ConvertTo-Json -InputObject @($made) -Compress -Depth 4) -Type String
    $off = @(Get-ActiveOffProfiles)
    if ($off.Count) { Set-NetFirewallProfile -Profile $off -Enabled True }
    $gd = 'on'
    try { Register-Guard } catch { $gd = 'FAIL' }

    Start-Sleep -Seconds 2
    $rules = Get-ActiveRuleCount
    $still = @(Get-ActiveOffProfiles)
    $msg = "active=$rules/$(@($specs).Count) profiles_off=$($still -join ',') guard=$gd failed=$($err -join ',') $(Get-PlanSummary $p $specs)"
    # เหตุผลไว้ท้ายบรรทัด (alert แสดงต่อจาก detail) : ไม่มีเหตุผล = ต้องไล่เองที่เครื่องทาง VNC
    if ($why.Count) { $msg += " why=" + ((@($why | Select-Object -Unique) -join ' | ') -replace '\s+', ' ') }
    if ($rules -ne @($specs).Count -or $still.Count -or $err.Count -or $gd -ne 'on') {
        # rule ไม่อยู่ใน ActiveStore = GPO ไม่รับ local rule -> กักไม่ติด
        Write-IsoLog "FAIL isolate: $msg"
        return 1
    }
    Write-IsoLog "OK isolate: $msg"
    0
}

function Invoke-Release {
    # ถอน task ก่อนลบ rule : guard ที่ยังอยู่จะสร้าง rule คืน
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    $saved = Get-ItemProperty -Path $RegPath -ErrorAction SilentlyContinue
    $prev = @("$($saved.PrevOff)" -split ',' | Where-Object { $_ })
    if ($prev.Count) { Set-NetFirewallProfile -Profile $prev -Enabled False }
    if ($saved) { Remove-Item -Path $RegPath -Force }
    Remove-Item -Path $AlertPath -Force -ErrorAction SilentlyContinue
    $rules = Get-ActiveRuleCount
    if ($rules) { Write-IsoLog "FAIL release: rules=$rules still active"; return 1 }
    Write-IsoLog "OK release: rules=0 restored_off=$($prev -join ',')"
    0
}

function Invoke-Status {
    $saved = Get-ItemProperty -Path $RegPath -ErrorAction SilentlyContinue
    $since = if ($saved) { $saved.IsolatedAt } else { '-' }
    Write-IsoLog ("STATUS isolated={0} rules={1} since={2} profiles_off={3} guard={4}" -f [bool]$saved, (Get-ActiveRuleCount), $since,
        ((Get-ActiveOffProfiles) -join ','), (Get-GuardInfo))
    0
}

function Invoke-ShowPlan {
    # dry-run: แสดงชุด rule ที่จะสร้าง ไม่แก้อะไร (รายละเอียดออกจอเท่านั้น ; log มีแต่จำนวน)
    $p = Get-Plan
    $specs = Get-RuleSet $p
    Write-IsoLog ("PLAN {0} policy_off={1}" -f (Get-PlanSummary $p $specs), ((Get-PolicyOffProfiles) -join ','))
    foreach ($s in $specs) {
        $ports = if ($s.PortField) { "$($s.PortField)=$(@($s.Ports) -join ',')" } else { '' }
        Write-Host ("  block {0,-8} {1,-6} {2} remote={3}" -f $s.Dir, $s.Proto, $ports, (@($s.Remote) -join ','))
    }
    0
}

function Invoke-DdOff {
    # ไม่เข้า lock ของการกัก : ปุ่มฉุกเฉินต้องไม่รอ guard / verify ; ไม่มี rule อยู่แล้ว = OK removed=0
    $m = @(Get-NetFirewallRule -DisplayName $DdRule -ErrorAction SilentlyContinue)
    if ($m.Count) { $m | Remove-NetFirewallRule }
    $left = @(Get-NetFirewallRule -DisplayName $DdRule -ErrorAction SilentlyContinue).Count
    if ($left) { Write-IsoLog "FAIL ddoff: left=$left"; return 1 }
    Write-IsoLog "OK ddoff: removed=$($m.Count)"
    0
}

# $Action มี ValidateSet -> ค่าจาก AR เก็บตัวแปรแยก (ค่าแปลกต้อง SKIP ไม่ใช่ throw)
$fromAr = -not $Action
$act = if ($fromAr) { Get-ArAction } else { $Action }
if (-not $act) {
    if ($fromAr -and [Console]::IsInputRedirected) { Write-IsoLog 'SKIP: no action in AR input' ; exit 0 }
    Write-Host 'usage: ssjmuk-isolate.ps1 -Action isolate|release|status|plan|guard|verify|ddoff'
    exit 2
}
if ($act -notin 'isolate', 'release', 'status', 'plan', 'guard', 'verify', 'ddoff') { Write-IsoLog 'SKIP: unknown action' ; exit 0 }

# lock เดียว : guard ที่รันค้างกลาง release ต้องไม่สร้าง rule คืนหลังถูกลบ
$mtx = $null
if ($act -in 'isolate', 'release', 'guard', 'verify') {
    # เปิด mutex ที่ SYSTEM สร้างไม่ได้ (admin ปลดทาง VNC) -> ทำต่อแบบไม่ lock : ทางปลดสำรองต้องไม่ล้มเพราะ lock
    try { $mtx = New-Object System.Threading.Mutex($false, $LockName) } catch { $mtx = $null }
    if ($mtx) { try { [void]$mtx.WaitOne(120000) } catch [System.Threading.AbandonedMutexException] {} }
}
try {
    $rc = switch ($act) {
        'isolate' { Invoke-Isolate }
        'release' { Invoke-Release }
        'status'  { Invoke-Status }
        'plan'    { Invoke-ShowPlan }
        'guard'   { Invoke-Guard }
        'verify'  { Invoke-Verify }
        'ddoff'   { Invoke-DdOff }
    }
} catch {
    Write-IsoLog "FAIL $act error: $($_.Exception.Message)"
    $rc = 1
} finally {
    if ($mtx) { try { $mtx.ReleaseMutex() } catch {}; $mtx.Dispose() }
}
# ISOLATE SCRIPT ENDED
exit ([int]@($rc)[-1])
