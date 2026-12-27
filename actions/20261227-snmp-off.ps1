<#
ปิดการถามสถานะ SNMP ของพอร์ตเครื่องพิมพ์ TCP/IP ที่อยู่คนละวงกับเครื่องนี้ (firewall บล็อก SNMP ข้ามวงอยู่แล้ว ถามไปก็ไม่เคยได้คำตอบ)
ทำไม: รายงาน firewall 24-26 ธ.ค. 69 เครื่องเหล่านี้ถูกบล็อก UDP 161 หลายพันครั้งต่อวัน กลบเหตุสแกน SNMP จริง ;
  พอร์ตที่พิมพ์เลข IP ผิดเป็น IP สาธารณะ = ส่ง SNMP ออกนอกหน่วยงาน
ไม่กระทบการพิมพ์ (คนละช่องทาง) ; ไม่ลบพอร์ต ไม่ restart spooler ; ค่าเดิมอยู่ใน BackupDir\snmp-ports.txt (Mode undo คืนได้)
ผล 1 บรรทัด ASCII ไม่มี IP: <dry|fix|undo> port=พอร์ต TCP/IP on=เปิด SNMP อยู่ off=ปิดรอบนี้ same=วงเดียวกันไม่แตะ pub=ชี้ IP สาธารณะ name=เป็นชื่อเครื่องไม่แตะ
  port=0 หรือ on=0 = ที่ยิง SNMP ไม่ใช่ Windows แต่เป็นโปรแกรมของยี่ห้อเครื่องพิมพ์
#>
param([string]$ResultPath, [string]$BackupDir, [string]$Mode = 'fix', [object[]]$TestPorts, [object[]]$TestNets)
$ErrorActionPreference = 'Stop'
$Key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\Standard TCP/IP Port\Ports'

function ConvertTo-IpInt([string]$Ip) {
    $a = $null
    if ($Ip -notmatch '^\d+(\.\d+){3}$' -or -not [Net.IPAddress]::TryParse($Ip, [ref]$a)) { return $null }
    $b = $a.GetAddressBytes(); [Array]::Reverse($b)
    [long][BitConverter]::ToUInt32($b, 0)
}
function Test-SameNet([string]$Ip, $Nets) {
    $i = ConvertTo-IpInt $Ip
    foreach ($n in $Nets) {
        $size = [long][math]::Pow(2, 32 - $n.Prefix)
        if ([math]::Floor($i / $size) -eq [math]::Floor((ConvertTo-IpInt $n.Ip) / $size)) { return $true }
    }
    $false
}
function Test-PublicIp([string]$Ip) {
    $Ip -notmatch '^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|0\.|22[4-9]\.|2[3-5]\d\.)'
}
function Get-Nets {
    @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.AddressState -eq 'Preferred' -and $_.IPAddress -notmatch '^(127|169\.254)\.' } |
        ForEach-Object { @{ Ip = $_.IPAddress; Prefix = [int]$_.PrefixLength } })
}
function Set-PortSnmp($Port, [bool]$On) {
    if ($TestPorts) { $Port.SNMPEnabled = $On; return $true }
    # Set-CimInstance ใช้ไม่ได้ (ช่องนี้เป็น readonly ใน CIM) ; WMI ต้องเปิด privilege
    $w = Get-WmiObject Win32_TCPIPPrinterPort -EnableAllPrivileges | Where-Object { $_.Name -eq $Port.Name }
    $w.SNMPEnabled = $On
    $null = $w.Put()
    # อ่านค่าที่ spooler ใช้จริง ไม่เชื่อผลของคำสั่ง
    $v = (Get-ItemProperty -LiteralPath "$Key\$($Port.Name)" -Name 'SNMP Enabled' -ErrorAction SilentlyContinue).'SNMP Enabled'
    [bool]$v -eq $On
}

$step = 'read'
try {
    $ports = @(if ($TestPorts) { $TestPorts } else { Get-CimInstance Win32_TCPIPPrinterPort })
    $save = Join-Path $BackupDir 'snmp-ports.txt'
    $bad = 0
    if ($Mode -eq 'undo') {
        $step = 'undo'
        $names = @(if (Test-Path -LiteralPath $save) { Get-Content -LiteralPath $save -Encoding UTF8 })
        $back = 0
        foreach ($p in $ports) { if ($p.Name -in $names) { if (Set-PortSnmp $p $true) { $back++ } else { $bad++ } } }
        Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "undo back=$back fail=$bad"
        exit $(if ($bad) { 2 } else { 0 })
    }
    $step = 'net'
    $nets = @(if ($TestNets) { $TestNets } else { Get-Nets })
    if (-not $nets.Count) { Set-Content -LiteralPath $ResultPath -Encoding ascii -Value 'hold no-ip'; exit 2 }
    $on = 0; $off = 0; $same = 0; $pub = 0; $name = 0
    foreach ($p in $ports) {
        if (-not $p.SNMPEnabled) { continue }
        $on++
        $step = 'port'
        if ($null -eq (ConvertTo-IpInt "$($p.HostAddress)")) { $name++; continue }
        if (Test-PublicIp $p.HostAddress) { $pub++ }
        if (Test-SameNet $p.HostAddress $nets) { $same++; continue }
        if ($Mode -ne 'fix') { $off++; continue }
        $step = 'save'
        if (-not ((Test-Path -LiteralPath $save) -and $p.Name -in @(Get-Content -LiteralPath $save -Encoding UTF8))) {
            Add-Content -LiteralPath $save -Encoding UTF8 -Value $p.Name
        }
        $step = 'set'
        if (Set-PortSnmp $p $false) { $off++ } else { $bad++ }
    }
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "$Mode port=$($ports.Count) on=$on off=$off same=$same pub=$pub name=$name fail=$bad"
    if ($bad) { exit 2 }
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error $step line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
