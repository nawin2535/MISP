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
param(
    [ValidateSet('', 'isolate', 'release', 'status', 'plan')][string]$Action = '',
    [string]$ManagerIp = ''
)

$ErrorActionPreference = 'Stop'
$Group    = 'SSJMUK-ISOLATE'
$RegPath  = 'HKLM:\SOFTWARE\SSJMUK\Isolate'
$AgentDir = "${env:ProgramFiles(x86)}\ossec-agent"
$LogFile  = Join-Path $AgentDir 'active-response\active-responses.log'
$VncRule  = 'SSJMUK VNC helpdesk'
# IPv6 ทั้งหมดต้องเขียนเป็นช่วง : New-NetFirewallRule ไม่รับ '::/0' (prefix ยาว 0 = invalid ; e2e 7 ธ.ค. 2569 rule V6 ล้ม)
$V6All    = '::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
$Inv      = [Globalization.CultureInfo]::InvariantCulture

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

function Invoke-Isolate {
    $p = Get-Plan
    if (-not @($p.Manager).Count) { Write-IsoLog 'FAIL isolate: manager IP unknown -> no change (cannot release remotely)'; return 1 }
    $pol = @(Get-PolicyOffProfiles)
    if ($pol.Count) { Write-IsoLog "FAIL isolate: firewall off by policy ($($pol -join ',')) -> no change ; use AP block (A2/A3)"; return 1 }
    $specs = Get-RuleSet $p

    if (-not (Get-ItemProperty -Path $RegPath -ErrorAction SilentlyContinue)) {
        # บันทึกสถานะก่อนกักครั้งแรกเท่านั้น (กักซ้ำต้องไม่ทับค่าเดิม ไม่งั้นปลดแล้ว firewall ค้างเปิด)
        New-Item -Path $RegPath -Force | Out-Null
        Set-ItemProperty -Path $RegPath -Name PrevOff -Value ((Get-ActiveOffProfiles) -join ',') -Type String
        Set-ItemProperty -Path $RegPath -Name IsolatedAt -Value ((Get-Date).ToString('s', $Inv)) -Type String
    }

    Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    $err = @(); $why = @()
    foreach ($s in $specs) {
        $a = @{ Name = $s.Name; DisplayName = $s.Name; Group = $Group; Direction = $s.Dir; Action = 'Block'; Profile = 'Any'
                RemoteAddress = $s.Remote; Enabled = 'True' }
        if ($s.Proto -ne 'Any') { $a.Protocol = $s.Proto }
        if ($s.PortField -and @($s.Ports) -notcontains 'Any') { $a[$s.PortField] = $s.Ports }
        # rule หนึ่งล้มต้องไม่หยุดที่เหลือ (กักบางส่วนดีกว่าไม่กัก) ; รายงาน FAIL ท้าย
        try { New-NetFirewallRule @a | Out-Null } catch { $err += $s.Name; $why += $_.Exception.Message.Trim() }
    }
    $off = @(Get-ActiveOffProfiles)
    if ($off.Count) { Set-NetFirewallProfile -Profile $off -Enabled True }

    Start-Sleep -Seconds 2
    $rules = Get-ActiveRuleCount
    $still = @(Get-ActiveOffProfiles)
    $msg = "active=$rules/$(@($specs).Count) profiles_off=$($still -join ',') failed=$($err -join ',') $(Get-PlanSummary $p $specs)"
    # เหตุผลไว้ท้ายบรรทัด (alert แสดงต่อจาก detail) : ไม่มีเหตุผล = ต้องไล่เองที่เครื่องทาง VNC
    if ($why.Count) { $msg += " why=" + ((@($why | Select-Object -Unique) -join ' | ') -replace '\s+', ' ') }
    if ($rules -ne @($specs).Count -or $still.Count -or $err.Count) {
        # rule ไม่อยู่ใน ActiveStore = GPO ไม่รับ local rule -> กักไม่ติด
        Write-IsoLog "FAIL isolate: $msg"
        return 1
    }
    Write-IsoLog "OK isolate: $msg"
    0
}

function Invoke-Release {
    Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    $saved = Get-ItemProperty -Path $RegPath -ErrorAction SilentlyContinue
    $prev = @("$($saved.PrevOff)" -split ',' | Where-Object { $_ })
    if ($prev.Count) { Set-NetFirewallProfile -Profile $prev -Enabled False }
    if ($saved) { Remove-Item -Path $RegPath -Force }
    $rules = Get-ActiveRuleCount
    if ($rules) { Write-IsoLog "FAIL release: rules=$rules still active"; return 1 }
    Write-IsoLog "OK release: rules=0 restored_off=$($prev -join ',')"
    0
}

function Invoke-Status {
    $saved = Get-ItemProperty -Path $RegPath -ErrorAction SilentlyContinue
    $since = if ($saved) { $saved.IsolatedAt } else { '-' }
    Write-IsoLog ("STATUS isolated={0} rules={1} since={2} profiles_off={3}" -f [bool]$saved, (Get-ActiveRuleCount), $since, ((Get-ActiveOffProfiles) -join ','))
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

# $Action มี ValidateSet -> ค่าจาก AR เก็บตัวแปรแยก (ค่าแปลกต้อง SKIP ไม่ใช่ throw)
$fromAr = -not $Action
$act = if ($fromAr) { Get-ArAction } else { $Action }
if (-not $act) {
    if ($fromAr -and [Console]::IsInputRedirected) { Write-IsoLog 'SKIP: no action in AR input' ; exit 0 }
    Write-Host 'usage: ssjmuk-isolate.ps1 -Action isolate|release|status|plan'
    exit 2
}
if ($act -notin 'isolate', 'release', 'status', 'plan') { Write-IsoLog 'SKIP: unknown action' ; exit 0 }

try {
    $rc = switch ($act) {
        'isolate' { Invoke-Isolate }
        'release' { Invoke-Release }
        'status'  { Invoke-Status }
        'plan'    { Invoke-ShowPlan }
    }
} catch {
    Write-IsoLog "FAIL $act error: $($_.Exception.Message)"
    $rc = 1
}
# ISOLATE SCRIPT ENDED
exit ([int]@($rc)[-1])
