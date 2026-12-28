# ปิดขาออกไปเครื่องลูกข่ายวงอื่น / วงเดียวกัน (user สั่ง 28 ธ.ค. 69) ; รันทุกวัน
# ค่ามาจาก ssjmuk-isolate.conf (Wazuh shared): OutNets=<ip>-<ip>,... วงที่ปิด ; OutKeep=<ip>,... gateway / broadcast ที่ห้ามปิด
#   ไม่มีไฟล์ / ค่าผิด = ไม่สร้าง rule (exit 3 / 2)
# ปิดเฉพาะวงเครื่องลูกข่าย : อินเทอร์เน็ต / server / Wazuh / ไฟล์ฟลีต อยู่นอกวงนี้ ใช้ได้ตามเดิม ; เน็ตบ้านของโน้ตบุ๊กไม่กระทบ
# เว้นไว้: OutKeep + gateway จริงของเครื่อง, DNS / DHCP server, printer ในเครือข่ายที่เครื่องนี้ใช้อยู่ (หาเอง), รายการ PrintVia ของ ssjmuk-isolate.conf
#   PrintVia=<id เครื่องแชร์ ; 000 = printer ที่ไม่มี agent>:<ip>><client id>:<ip>,...
# Windows Firewall: Block ชนะ Allow เสมอ -> เว้นด้วยการตัด IP ออกจากช่วงที่บล็อก ไม่ใช่สร้าง rule Allow
# IPv6 ในวงเดียวกัน (fe80::/10) ปิดเฉพาะ TCP : Windows ใช้ต่อ SMB / RPC ข้ามเครื่องได้ ; ไม่ปิด ICMPv6 / UDP เพราะใช้หาเพื่อนบ้าน
# printer ที่หา IP ไม่ได้ = ไม่สร้าง rule ใหม่ + exit 3 (WARN) : ไม่ให้พิมพ์เสียแบบเงียบ ; rule เดิมถ้ามีคงไว้
# ถอน: $Mode = 'undo' (เปลี่ยน Sha ใน client-hygiene.ps1) ; รายเครื่อง: Remove-NetFirewallRule -DisplayName 'SSJMUK Isolate Outbound','SSJMUK Isolate Outbound IPv6'
param(
    [string]$ResultPath, [string]$BackupDir,
    [string]$ConfigPath = "${env:ProgramFiles(x86)}\ossec-agent\shared\ssjmuk-isolate.conf",
    [string]$KeysPath = "${env:ProgramFiles(x86)}\ossec-agent\client.keys",
    [string]$Mode = 'apply'
)
$ErrorActionPreference = 'Stop'
$name = 'SSJMUK Isolate Outbound'; $name6 = 'SSJMUK Isolate Outbound IPv6'; $net6 = 'fe80::/10'
$Nets = @()   # จาก OutNets= (ค่าของหน่วยงานไม่อยู่ใน repo public)
$maxPrinters = 10
$ipRx = '^\d{1,3}(\.\d{1,3}){3}$'
function Write-Result([string]$Text, [int]$Code) {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $Text
    exit $Code
}
function Get-Mine([string]$N = $name) { Get-NetFirewallRule -DisplayName $N -ErrorAction SilentlyContinue }
function Test-Rule($Rule) { @($Rule).Count -eq 1 -and "$($Rule[0].Enabled)" -eq 'True' -and "$($Rule[0].Action)" -eq 'Block' -and "$($Rule[0].Direction)" -eq 'Outbound' }
function ConvertTo-Num([string]$Ip) { $b = ([Net.IPAddress]::Parse($Ip)).GetAddressBytes(); [long]$b[0] * 16777216 + [long]$b[1] * 65536 + [long]$b[2] * 256 + $b[3] }
function ConvertTo-Ip([long]$N) { '{0}.{1}.{2}.{3}' -f [Math]::Floor($N / 16777216), ([Math]::Floor($N / 65536) % 256), ([Math]::Floor($N / 256) % 256), ($N % 256) }
# ตัด IP ที่เว้นออกจากทุกวง -> รายการช่วง ; เหลือที่อยู่เดียว = IP เดี่ยว
function Format-Range([long]$A, [long]$B) { if ($A -eq $B) { ConvertTo-Ip $A } else { '{0}-{1}' -f (ConvertTo-Ip $A), (ConvertTo-Ip $B) } }
function Get-Ranges([string[]]$Allow) {
    $skip = @($Allow | Where-Object { $_ -match $ipRx } | ForEach-Object { ConvertTo-Num $_ } | Sort-Object -Unique)
    foreach ($n in $Nets) {
        $p = $n -split '-'; $from = ConvertTo-Num $p[0]; $end = ConvertTo-Num $p[1]
        foreach ($s in $skip) {
            if ($s -lt $from -or $s -gt $end) { continue }
            if ($s -gt $from) { Format-Range $from ($s - 1) }
            $from = $s + 1
        }
        if ($from -le $end) { Format-Range $from $end }
    }
}
# Windows อ่านกลับได้หลายรูปแบบ (เดี่ยว / ช่วง / mask) -> เทียบเป็นตัวเลข ; อ่านไม่ออก (Any / LocalSubnet) = 'bad'
function Get-Key($List) {
    $r = foreach ($x in @($List)) {
        $x = "$x"
        if ($x -match '^([\d.]+)-([\d.]+)$') { '{0}-{1}' -f (ConvertTo-Num $Matches[1]), (ConvertTo-Num $Matches[2]) }
        elseif ($x -match '^([\d.]+)/([\d.]+)$') {
            $ip = ConvertTo-Num $Matches[1]; $mask = $Matches[2]   # -match ครั้งถัดไปทับ $Matches
            $size = if ($mask -match '\.') { 4294967296 - (ConvertTo-Num $mask) } else { [long][Math]::Pow(2, 32 - [int]$mask) }
            '{0}-{1}' -f $ip, ($ip + $size - 1)
        } elseif ($x -match $ipRx) { $n = ConvertTo-Num $x; "$n-$n" } else { 'bad' }
    }
    @($r | Sort-Object) -join ','
}
function Resolve-Name([string]$H) {
    if ($H -match $ipRx) { return $H }
    try { @([Net.Dns]::GetHostAddresses($H) | Where-Object { "$($_.AddressFamily)" -eq 'InterNetwork' } | ForEach-Object { "$_" }) } catch { @() }
}
# IP ของ printer ที่เครื่องนี้ใช้ ; คืน @{ Ips ; Bad = จำนวนที่หาไม่ได้ ; Kind = ชนิดพอร์ต ; Peers = จำนวนเครื่องคนอื่นที่แชร์ printer } ; USB / พอร์ตในเครื่อง = ไม่ต้องใช้ network
function Get-PrinterIps {
    $ips = @(); $bad = 0; $hosts = @(); $kind = @(); $peers = @()
    $ports = @{}; $desc = @{}
    foreach ($p in @(Get-PrinterPort)) { $ports["$($p.Name)"] = "$($p.PrinterHostAddress)"; $desc["$($p.Name)"] = "$($p.Description)" }
    foreach ($p in @(Get-Printer)) {
        $pn = "$($p.PortName)"
        if ("$($p.Type)" -eq 'Connection') { $peers += "$($p.ComputerName)"; continue }
        if ($ports[$pn]) { $hosts += $ports[$pn]; continue }
        if ($pn -match '^\\\\([^\\]+)\\') { $peers += $Matches[1]; continue }
        if ("$($p.Location)" -match '//(\d{1,3}(?:\.\d{1,3}){3})[:/]' -or $pn -match '(\d{1,3}(?:\.\d{1,3}){3})') { $ips += $Matches[1]; continue }
        # ชื่อพอร์ตที่ไม่รู้จัก = นับเป็นหาไม่ได้ (ข้ามเงียบ = printer นั้นพิมพ์ไม่ได้โดยไม่มีใครรู้) ; การ์ดบอกแค่ตัวอักษรนำ ไม่มีชื่อเครื่อง
        if ($pn -notmatch '^(USB|DOT4|LPT|COM\d|FILE:|nul:|PORTPROMPT:|SHRFAX:|XPSPort|TS\d|FOXIT)' -and $desc[$pn] -notmatch '^(Local Port|Virtual printer port)') {
            $bad++; $kind += $(if ($pn -match '^[A-Za-z]{1,8}') { $Matches[0] } else { 'other' })
        }
    }
    # printer ที่ต่อผ่านเครื่องอื่นเก็บรายผู้ใช้ ; สคริปต์รันเป็น SYSTEM จึงต้องอ่านจาก HKU ของผู้ใช้ที่ login อยู่
    foreach ($k in @(Get-ChildItem 'Registry::HKEY_USERS\*\Printers\Connections' -ErrorAction SilentlyContinue)) {
        if ("$($k.PSChildName)" -match '^,,([^,]+),') { $peers += $Matches[1] }
    }
    foreach ($h in @($hosts | Where-Object { $_ } | Sort-Object -Unique)) {
        $r = @(Resolve-Name $h)
        if ($r.Count) { $ips += $r } else { $bad++; $kind += 'host' }
    }
    @{ Ips = @($ips | Sort-Object -Unique); Bad = $bad; Kind = (@($kind | Sort-Object -Unique) -join '+'); Peers = @($peers | ForEach-Object { "$_".Trim('\').ToLower() } | Where-Object { $_ } | Sort-Object -Unique).Count }
}
$step = 'read'
try {
    if ($Mode -eq 'undo') { $m = @(Get-Mine) + @(Get-Mine $name6); $m | Remove-NetFirewallRule; Write-Result "undo removed=$($m.Count)" 0 }
    $first = "$(Get-Content -LiteralPath $KeysPath -TotalCount 1 -ErrorAction SilentlyContinue)"
    $id = if ($first -match '^\s*(\d{3,})\s') { $Matches[1] } else { '' }
    $via = @(); $cfg = @{}
    foreach ($l in @(Get-Content -LiteralPath $ConfigPath -ErrorAction SilentlyContinue)) {
        if ($l -match '^\s*(OutNets|OutKeep)\s*=\s*(.*?)\s*$') { $cfg[$Matches[1]] = @($Matches[2] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        if ($l -match '^\s*PrintVia\s*=\s*(.*?)\s*$') {
            foreach ($e in $Matches[1] -split ',') { if ($e.Trim() -match '^(\d{3,}):([\d.]+)>(\d{3,}):([\d.]+)$' -and $Matches[3] -eq $id) { $via += $Matches[2] } }
        }
    }
    $step = 'config'
    if (-not $cfg['OutNets']) { Write-Result "no-config rule=$(@(Get-Mine).Count)" 3 }
    $Nets = @($cfg['OutNets'])
    # ช่วงกว้างผิดปกติ = ปิด server / อินเทอร์เน็ต ทั้งเครื่อง -> จำกัดวง private 192.168 และไม่เกิน 2048 ที่อยู่ต่อช่วง
    $badNet = @($Nets | Where-Object { $_ -notmatch '^192\.168\.\d{1,3}\.\d{1,3}-192\.168\.\d{1,3}\.\d{1,3}$' -or $(try { $q = $_ -split '-'; $d = (ConvertTo-Num $q[1]) - (ConvertTo-Num $q[0]); $d -lt 0 -or $d -ge 2048 } catch { $true }) }).Count
    $badKeep = @($cfg['OutKeep'] | Where-Object { $_ -and $_ -notmatch $ipRx }).Count
    if ($badNet -or $badKeep -or $Nets.Count -gt 8 -or -not $cfg['OutKeep']) { Write-Result "bad-config net=$badNet keep=$badKeep n=$($Nets.Count)" 2 }
    $step = 'printers'
    $pr = Get-PrinterIps
    $inNet = @($pr.Ips | Where-Object { $n = ConvertTo-Num $_; @($Nets | Where-Object { $q = $_ -split '-'; $n -ge (ConvertTo-Num $q[0]) -and $n -le (ConvertTo-Num $q[1]) }).Count })
    $step = 'net'
    $keep = @($cfg['OutKeep'])   # gateway + broadcast (driver ใช้หา printer / ชื่อเครื่อง)
    $keep += @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.NextHop)" })
    $keep += @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses })
    $keep += @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'DHCPEnabled=TRUE' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.DHCPServer)" })
    $have = @(Get-Mine)
    $on = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.Enabled)" -eq 'True' }).Count
    $tail = "pr=$($inNet.Count) peer=$($pr.Peers) via=$($via.Count) unres=$($pr.Bad)$(if ($pr.Kind) { "($($pr.Kind))" }) fwon=$on/3"
    # เครื่องคนอื่นที่แชร์ printer ไม่เว้นให้เอง (รายการเก่าค้างได้) : ต้องอยู่ใน PrintVia ; เครื่องที่ยังไม่มี PrintVia = รอตัดสิน
    if ($pr.Peers -and -not $via.Count) { Write-Result "hold peer rule=$($have.Count) $tail" 3 }
    if ($pr.Bad) { Write-Result "hold rule=$($have.Count) $tail" 3 }
    if ($inNet.Count -gt $maxPrinters) { Write-Result "hold too-many rule=$($have.Count) $tail" 3 }
    $step = 'apply'
    $want = @(Get-Ranges ($keep + $inNet + $via))
    $key = Get-Key $want
    if (-not $want.Count -or $key -match 'bad') { Write-Result "bad-ranges $tail" 2 }
    if ((Test-Rule $have) -and (Get-Key ($have[0] | Get-NetFirewallAddressFilter).RemoteAddress) -eq $key) {
        $r = 'ok'
    } else {
        $have | Remove-NetFirewallRule
        New-NetFirewallRule -DisplayName $name -Direction Outbound -Action Block -Profile Any -Enabled True -RemoteAddress $want | Out-Null
        $now = @(Get-Mine)
        if ($now.Count -ne 1 -or (Get-Key ($now[0] | Get-NetFirewallAddressFilter).RemoteAddress) -ne $key) {
            $now | Remove-NetFirewallRule
            Write-Result "verify-failed removed=$($now.Count) $tail" 2
        }
        $r = 'set'
    }
    $step = 'apply6'
    $six = @(Get-Mine $name6)
    if (-not (Test-Rule $six) -or "$(($six[0] | Get-NetFirewallAddressFilter).RemoteAddress)" -ne $net6) {
        $six | Remove-NetFirewallRule
        New-NetFirewallRule -DisplayName $name6 -Direction Outbound -Action Block -Profile Any -Enabled True -Protocol TCP -RemoteAddress $net6 | Out-Null
        $six = @(Get-Mine $name6)
        if ($six.Count -ne 1 -or "$(($six[0] | Get-NetFirewallAddressFilter).RemoteAddress)" -ne $net6) {
            $six | Remove-NetFirewallRule
            Write-Result "verify6-failed n=$($want.Count) $tail" 2
        }
        $r = 'set'
    }
    if ($on -lt 3) { Write-Result "$r n=$($want.Count) v6 $tail fw-off" 3 }
    Write-Result "$r n=$($want.Count) v6 $tail" 0
} catch {
    Write-Result "error $step line $($_.InvocationInfo.ScriptLineNumber)" 1
}
