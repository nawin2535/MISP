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
# วิธีกัก: Block rule ขาเข้า + ขาออก ที่ RemoteAddress = IPv4 ทุกช่วงยกเว้นรายการยกเว้น + IPv6 ทั้งหมด
# (Block ชนะ Allow ทุก rule เดิม เช่น File and Printer Sharing ; แค่ตั้ง default block ไม่พอ)
# รายการยกเว้นอ่านจากเครื่องตอนรัน (repo นี้ public ห้ามฝัง IP) :
#   manager จาก ossec.conf (ชื่อ host -> resolve ก่อนกัก เพราะหลังกัก DNS ใช้ไม่ได้)
#   เครื่อง helpdesk จาก rule 'SSJMUK VNC helpdesk' (VNC เข้าไปเก็บหลักฐาน / ถอน)
#   DHCP server + 255.255.255.255 (lease หมดแล้วเครื่องหลุด IP = ต่อ manager ไม่ได้ = ปลดทางไกลไม่ได้)
# ไม่ยกเว้น file server (เป้าลามที่แย่ที่สุด) ; เก็บหลักฐานผ่าน VNC แทน
param(
    [ValidateSet('', 'isolate', 'release', 'status', 'plan')][string]$Action = '',
    [string]$ManagerIp = '',
    [string]$ExtraExclude = ''
)

$ErrorActionPreference = 'Stop'
$Group    = 'SSJMUK-ISOLATE'
$RegPath  = 'HKLM:\SOFTWARE\SSJMUK\Isolate'
$AgentDir = "${env:ProgramFiles(x86)}\ossec-agent"
$LogFile  = Join-Path $AgentDir 'active-response\active-responses.log'
$VncRule  = 'SSJMUK VNC helpdesk'
$Inv      = [Globalization.CultureInfo]::InvariantCulture
$RuleDefs = @(
    @{ Name = 'SSJMUK-ISOLATE-V4-IN';  Dir = 'Inbound';  V = 4 },
    @{ Name = 'SSJMUK-ISOLATE-V4-OUT'; Dir = 'Outbound'; V = 4 },
    @{ Name = 'SSJMUK-ISOLATE-V6-IN';  Dir = 'Inbound';  V = 6 },
    @{ Name = 'SSJMUK-ISOLATE-V6-OUT'; Dir = 'Outbound'; V = 6 }
)

function Write-IsoLog([string]$Msg) {
    # ASCII อย่างเดียว ; ไม่มีชื่อเครื่อง/ผู้ใช้ (agent id มีใน alert อยู่แล้ว)
    $line = '{0} ssjmuk-isolate: {1}' -f (Get-Date).ToString('yyyy/MM/dd HH:mm:ss', $Inv), ($Msg -replace '[^\x20-\x7E]', '?')
    Write-Host $line
    try { Add-Content -Path $LogFile -Value $line -Encoding ASCII } catch {}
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
    $nums = @($Exclude | ForEach-Object { ConvertTo-IpNum $_ } | Sort-Object -Unique)
    $out = New-Object System.Collections.Generic.List[string]
    $start = [int64]0
    foreach ($n in $nums) {
        if ($n -gt $start) { $out.Add(('{0}-{1}' -f (ConvertFrom-IpNum $start), (ConvertFrom-IpNum ($n - 1)))) }
        $start = $n + 1
    }
    if ($start -le 4294967295) { $out.Add(('{0}-255.255.255.255' -f (ConvertFrom-IpNum $start))) }
    , $out.ToArray()
}

function Get-ManagerIps {
    if ($ManagerIp) { return @($ManagerIp -split '\s*,\s*' | Where-Object { Test-Ipv4 $_ }) }
    $conf = Join-Path $AgentDir 'ossec.conf'
    $txt = [IO.File]::ReadAllText($conf)
    $client = [regex]::Match($txt, '(?s)<client>.*?</client>').Value
    $ips = @()
    foreach ($m in [regex]::Matches($client, '<address>\s*([^<\s]+)\s*</address>')) {
        $h = $m.Groups[1].Value
        if (Test-Ipv4 $h) { $ips += $h; continue }
        try {
            $ips += @([Net.Dns]::GetHostAddresses($h) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { "$_" })
        } catch { Write-IsoLog "WARN resolve manager host failed" }
    }
    @($ips | Sort-Object -Unique)
}

function Get-HelpdeskIps {
    $r = Get-NetFirewallRule -DisplayName $VncRule -ErrorAction SilentlyContinue
    if (-not $r) { return @() }
    @(@(($r | Get-NetFirewallAddressFilter).RemoteAddress) | Where-Object { Test-Ipv4 $_ } | Sort-Object -Unique)
}

function Get-DhcpIps {
    $a = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True AND DHCPEnabled=True' -ErrorAction SilentlyContinue |
        ForEach-Object { $_.DHCPServer } | Where-Object { $_ -and (Test-Ipv4 $_) })
    @(($a + '255.255.255.255') | Sort-Object -Unique)
}

function Get-Plan {
    $mgr = @(Get-ManagerIps)
    $help = @(Get-HelpdeskIps)
    $dhcp = @(Get-DhcpIps)
    $extra = @($ExtraExclude -split '\s*,\s*' | Where-Object { $_ -and (Test-Ipv4 $_) })
    $ex = @(($mgr + $help + $dhcp + $extra) | Sort-Object -Unique)
    [pscustomobject]@{
        Manager = $mgr; Helpdesk = $help; Dhcp = $dhcp; Exclude = $ex
        Ranges  = $(if ($mgr.Count) { Get-ComplementRanges $ex } else { @() })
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

function Get-OpenFlowCount([string[]]$Exclude) {
    # TCP ที่ยังค้างไปเครื่องนอกรายการยกเว้น (หลักฐานว่า rule ตัด flow เดิมด้วย ; ค่าที่คาด = 0)
    @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object {
        $_.RemoteAddress -notmatch '^(127\.|::1$)' -and $Exclude -notcontains $_.RemoteAddress
    }).Count
}

function Get-Saved {
    Get-ItemProperty -Path $RegPath -ErrorAction SilentlyContinue
}

function Invoke-Isolate {
    $p = Get-Plan
    if (-not $p.Manager.Count) { Write-IsoLog 'FAIL isolate: manager IP unknown -> no change (cannot release remotely)'; return 1 }
    $pol = @(Get-PolicyOffProfiles)
    if ($pol.Count) { Write-IsoLog "FAIL isolate: firewall off by policy ($($pol -join ',')) -> no change ; use AP block (A2/A3)"; return 1 }

    $saved = Get-Saved
    if (-not $saved) {
        # บันทึกสถานะก่อนกักครั้งแรกเท่านั้น (กักซ้ำต้องไม่ทับค่าเดิม ไม่งั้นปลดแล้ว firewall ค้างเปิด)
        New-Item -Path $RegPath -Force | Out-Null
        Set-ItemProperty -Path $RegPath -Name PrevOff -Value ((Get-ActiveOffProfiles) -join ',') -Type String
        Set-ItemProperty -Path $RegPath -Name IsolatedAt -Value ((Get-Date).ToString('s', $Inv)) -Type String
    }

    Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    foreach ($d in $RuleDefs) {
        $addr = if ($d.V -eq 4) { $p.Ranges } else { @('::/0') }
        New-NetFirewallRule -Name $d.Name -DisplayName $d.Name -Group $Group -Direction $d.Dir -Action Block `
            -Profile Any -RemoteAddress $addr -Enabled True | Out-Null
    }
    $off = @(Get-ActiveOffProfiles)
    if ($off.Count) { Set-NetFirewallProfile -Profile $off -Enabled True }

    Start-Sleep -Seconds 3
    $rules = Get-ActiveRuleCount
    $still = @(Get-ActiveOffProfiles)
    $flows = Get-OpenFlowCount $p.Exclude
    $msg = "rules=$rules/4 profiles_off=$($still -join ',') exclude=$($p.Exclude.Count) (mgr=$($p.Manager.Count) helpdesk=$($p.Helpdesk.Count) dhcp=$($p.Dhcp.Count)) open_flows=$flows"
    if ($rules -ne 4 -or $still.Count) {
        # rule ไม่อยู่ใน ActiveStore = GPO ไม่รับ local rule -> กักไม่ติด
        Write-IsoLog "FAIL isolate: $msg"
        return 1
    }
    Write-IsoLog "OK isolate: $msg"
    0
}

function Invoke-Release {
    Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    $saved = Get-Saved
    $prev = @("$($saved.PrevOff)" -split ',' | Where-Object { $_ })
    if ($prev.Count) { Set-NetFirewallProfile -Profile $prev -Enabled False }
    if ($saved) { Remove-Item -Path $RegPath -Force }
    $rules = Get-ActiveRuleCount
    if ($rules) { Write-IsoLog "FAIL release: rules=$rules still active"; return 1 }
    Write-IsoLog "OK release: rules=0 restored_off=$($prev -join ',')"
    0
}

function Invoke-Status {
    $saved = Get-Saved
    $since = if ($saved) { $saved.IsolatedAt } else { '-' }
    Write-IsoLog ("STATUS isolated={0} rules={1}/4 since={2} profiles_off={3}" -f [bool]$saved, (Get-ActiveRuleCount), $since, ((Get-ActiveOffProfiles) -join ','))
    0
}

function Invoke-ShowPlan {
    # dry-run: แสดงชุด rule ที่จะสร้าง ไม่แก้อะไร
    $p = Get-Plan
    Write-IsoLog ("PLAN mgr={0} helpdesk={1} dhcp={2} exclude={3} v4_ranges={4} policy_off={5}" -f $p.Manager.Count, $p.Helpdesk.Count,
        $p.Dhcp.Count, $p.Exclude.Count, $p.Ranges.Count, ((Get-PolicyOffProfiles) -join ','))
    $p.Ranges | ForEach-Object { Write-Host "  block v4 $_" }
    Write-Host '  block v6 ::/0'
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
