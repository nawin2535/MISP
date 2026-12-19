# default-deny (client-onboard/isolate/default-deny-PLAN.md ; 19 ธ.ค. 69) : บล็อกขาเข้าจาก IP ที่ไม่รู้จักในวงลูกข่าย VL33 / VL10 / VL20
# รายการมาจาก manager (known_list.py 09:30) -> Wazuh shared WindowClient/ssjmuk-known.conf ; รันทุกรอบ (Daily) :
#   Nets=<a-b>,.. Gw=<ip>,..  = วงลูกข่าย + gateway ของแต่ละวง
#   Known=<n> Deny=<a-b>,<ip>,...  = ช่วงที่ไม่มีเครื่องรู้จัก -> rule 'SSJMUK Isolate Unknown' Block Inbound (block ชนะ allow ทุก rule)
#   Off=1 = สวิตช์ปิดฉุกเฉิน : ลบ rule (AR ssjmuk-isolate ddoff ลบทันที ; บรรทัดนี้กันรอบ 10:00 สร้างคืน)
# ไม่มีไฟล์ / ค่าผิด -> ไม่แตะ rule เดิม (exit 2 ; SOAR wazuh.known_list เฝ้าตัวสร้าง) ; ตัวตรวจฝั่งเครื่องแยกจากตัวสร้าง :
#   ทุกช่วงอยู่ในวงเดียว a<=b , ไม่ครอบ gateway .1 , ไม่ครอบ IP ของ rule VNC helpdesk (บล็อกแล้วเข้าไปแก้ไม่ได้) , Known >= 80
#   , ไม่ครอบ default gateway / DHCP / DNS server ของ adapter ที่ใช้อยู่ (lease หมดแล้วต่อไม่ได้ = หลุดวง แก้ทางไกลไม่ได้ ; pilot VL33 ไม่ได้ทดสอบ VL10/VL20)
# อ่านกลับ: แปลงทั้งที่ต้องการและที่ Windows คืน (เดี่ยว / a-b / a/prefix / a/mask) เป็นช่วงตัวเลขที่รวมแล้วค่อยเทียบ
#   -> ไม่ขึ้นกับรูปแบบที่ Windows เขียนกลับ ; token อื่น (Any / LocalSubnet / ว่าง) = ไม่ตรง -> ลบ rule ทิ้ง (ไม่ปล่อย rule ที่อาจบล็อกทุกเครื่อง)
# ตัวนับของที่ถูกซ่อน: เปิด LogBlocked ของทุก profile + นับ DROP ขาเข้า 24 ชม. ที่ต้นทางอยู่ใน Deny ราย port ขึ้นการ์ด
# exit 3 (WARN): off / self-unknown (IP เครื่องนี้อยู่ใน Deny = global.db ไม่ตรงกับ IP จริง) / log-off (เปิด LogBlocked ไม่ได้)
# ย้อนกลับรายเครื่อง: Remove-NetFirewallRule -DisplayName 'SSJMUK Isolate Unknown'
param(
    [string]$ResultPath, [string]$BackupDir,
    [string]$ConfigPath = "${env:ProgramFiles(x86)}\ossec-agent\shared\ssjmuk-known.conf",
    [switch]$FunctionsOnly
)
$ErrorActionPreference = 'Stop'
$name = 'SSJMUK Isolate Unknown'
$vncRule = 'SSJMUK VNC helpdesk'
$minKnown = 80
$maxTokens = 400
# เลขวง + gateway มาจากไฟล์ (repo public ห้ามมี IP ภายใน) ; Test-Nets จำกัดว่าไฟล์ขอบล็อกได้กว้างแค่ไหน
$nets = @()
$gws = @()

function Write-Result([string]$Text, [int]$Code) {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $Text
    exit $Code
}
# IPv4 แบบเข้ม -> [int64] ; ไม่ใช่ IPv4 = $null (Net.IPAddress รับ '1' / '1.2' ด้วย จึงไม่ใช้)
function ConvertTo-IpInt([string]$S) {
    if ($S -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$') { return $null }
    $v = [int64]0
    foreach ($i in 1..4) { $o = [int64]$Matches[$i]; if ($o -gt 255) { return $null }; $v = $v * 256 + $o }
    $v
}
function ConvertTo-IpStr([int64]$V) { '{0}.{1}.{2}.{3}' -f (($V -shr 24) -band 255), (($V -shr 16) -band 255), (($V -shr 8) -band 255), ($V -band 255) }
# token เดียว -> @(a, b) ; รูปแบบที่ไม่รู้จัก = $null
function ConvertTo-Range([string]$T) {
    $T = "$T".Trim()
    if ($T -match '^([\d.]+)-([\d.]+)$') {
        $a = ConvertTo-IpInt $Matches[1]; $b = ConvertTo-IpInt $Matches[2]
        if ($null -eq $a -or $null -eq $b -or $a -gt $b) { return $null }
        return , @($a, $b)
    }
    if ($T -match '^([\d.]+)/([\d.]+)$') {
        $a = ConvertTo-IpInt $Matches[1]; $m = $Matches[2]
        if ($null -eq $a) { return $null }
        if ($m -match '^\d{1,2}$') { $p = [int]$m } else {
            $mv = ConvertTo-IpInt $m
            if ($null -eq $mv) { return $null }
            $p = -1
            foreach ($n in 0..32) { if ((([int64]4294967295 -shl (32 - $n)) -band [int64]4294967295) -eq $mv) { $p = $n } }
        }
        if ($p -lt 0 -or $p -gt 32) { return $null }
        $size = [int64][math]::Pow(2, 32 - $p)
        $start = $a - ($a % $size)
        return , @($start, ($start + $size - 1))
    }
    $a = ConvertTo-IpInt $T
    if ($null -eq $a) { return $null }
    , @($a, $a)
}
# รายการ token -> ช่วงที่เรียงและรวมช่วงติดกันแล้ว เป็นข้อความ 'a-b;a-b' (เทียบด้วย -eq ได้) ; มี token ผิด = $null
# ใช้ object A/B ไม่ใช่ array ซ้อน : ผลเรียงที่มีช่วงเดียว PowerShell แตก array ข้างในออก (test จับได้ 18 ธ.ค. 69)
function ConvertTo-Merged($Tokens) {
    $r = New-Object System.Collections.ArrayList
    foreach ($t in @($Tokens)) {
        $x = ConvertTo-Range "$t"
        if ($null -eq $x) { return $null }
        [void]$r.Add([pscustomobject]@{ A = $x[0]; B = $x[1] })
    }
    if (-not $r.Count) { return $null }
    $out = New-Object System.Collections.ArrayList
    $cur = $null
    foreach ($x in @($r | Sort-Object A)) {
        if ($null -ne $cur -and $x.A -le $cur.B + 1) { if ($x.B -gt $cur.B) { $cur.B = $x.B }; continue }
        if ($null -ne $cur) { [void]$out.Add($cur) }
        $cur = [pscustomobject]@{ A = $x.A; B = $x.B }
    }
    [void]$out.Add($cur)
    (@($out) | ForEach-Object { '{0}-{1}' -f $_.A, $_.B }) -join ';'
}
# ตัวตรวจ Nets= / Gw= : 1-4 วง วงละไม่เกิน 512 IP ใน private /16 , gateway วงละ 1 ตัวอยู่ในวงนั้น -> เหตุผล / '' = ผ่าน
function Test-Nets($NetTokens, $GwTokens) {
    $n = @($NetTokens); $g = @($GwTokens)
    if ($n.Count -lt 1 -or $n.Count -gt 4 -or $n.Count -ne $g.Count) { return "nets=$($n.Count)/$($g.Count)" }
    $all = ConvertTo-Range '192.168.0.0/16'
    foreach ($i in 0..($n.Count - 1)) {
        $x = ConvertTo-Range "$($n[$i])"; $y = ConvertTo-IpInt "$($g[$i])"
        if ($null -eq $x -or $null -eq $y -or $x[0] -lt $all[0] -or $x[1] -gt $all[1] -or ($x[1] - $x[0]) -ge 512) { return 'nets-range' }
        if ($y -lt $x[0] -or $y -gt $x[1]) { return 'gw-range' }
    }
    ''
}
# ตัวตรวจ Deny ของเครื่องเอง (ไม่เชื่อตัวสร้างอย่างเดียว) -> ข้อความเหตุผล / '' = ผ่าน
function Test-Deny($Tokens, $VncIps, $InfraIps) {
    if (-not @($Tokens).Count -or @($Tokens).Count -gt $maxTokens) { return "count=$(@($Tokens).Count)" }
    $gi = @($gws | ForEach-Object { ConvertTo-IpInt $_ })
    $vi = @($VncIps | ForEach-Object { ConvertTo-Range "$_" } | Where-Object { $null -ne $_ })
    $ii = @($InfraIps | ForEach-Object { ConvertTo-IpInt "$_" } | Where-Object { $null -ne $_ })
    foreach ($t in @($Tokens)) {
        $x = ConvertTo-Range "$t"
        if ($null -eq $x -or "$t" -match '/') { return 'format' }
        $inNet = @($nets | Where-Object { $w = ConvertTo-Range $_; $x[0] -ge $w[0] -and $x[1] -le $w[1] }).Count
        if (-not $inNet) { return 'out-of-range' }
        if (@($gi | Where-Object { $_ -ge $x[0] -and $_ -le $x[1] }).Count) { return 'gateway' }
        if (@($vi | Where-Object { $_[0] -le $x[1] -and $_[1] -ge $x[0] }).Count) { return 'vnc-helpdesk' }
        if (@($ii | Where-Object { $_ -ge $x[0] -and $_ -le $x[1] }).Count) { return 'dhcp-dns' }
    }
    ''
}
# DROP ขาเข้า 24 ชม. ที่ต้นทางอยู่ใน Deny -> 'n p=port:n,port:n' ; อ่าน log ปัจจุบัน + .old (Windows หมุนตามขนาด)
# คอลัมน์: date time action protocol src-ip dst-ip src-port dst-port size ... path [pid] (Win11 รุ่นใหม่มี pid ต่อท้าย -> หา RECEIVE ทั้งบรรทัด)
# loop ธรรมดา ไม่ใช้ pipeline ต่อบรรทัด (log 16 MB ~150k บรรทัด)
function Get-DropCount($Merged, [string[]]$Files, [datetime]$Since) {
    $rs = @($Merged -split ';' | ForEach-Object { $p = $_ -split '-'; , @([int64]$p[0], [int64]$p[1]) })
    # ชื่อต้องไม่ซ้ำ param [datetime]$Since (PowerShell ไม่แยกตัวพิมพ์ = ตัวแปรเดียว แปลงกลับเป็น datetime ตาม culture ไทย)
    $sinceStr = $Since.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    $n = 0; $ports = @{}
    foreach ($f in $Files) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        $fs = [IO.File]::Open($f, 'Open', 'Read', 'ReadWrite')
        $sr = New-Object IO.StreamReader($fs)
        try {
            while ($null -ne ($l = $sr.ReadLine())) {
                $c = $l.Split(' ')
                if ($c.Count -lt 8 -or $c[2] -ne 'DROP' -or $c -notcontains 'RECEIVE' -or [string]::CompareOrdinal("$($c[0]) $($c[1])", $sinceStr) -lt 0) { continue }
                $s = ConvertTo-IpInt $c[4]
                if ($null -eq $s) { continue }
                $hit = $false
                foreach ($x in $rs) { if ($s -ge $x[0] -and $s -le $x[1]) { $hit = $true; break } }
                if (-not $hit) { continue }
                $n++
                $k = "$($c[3].ToLower())$($c[7])"
                $ports[$k] = 1 + [int]$ports[$k]
            }
        } finally { $sr.Close() }
    }
    $top = @($ports.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Key):$($_.Value)" }) -join ','
    "$n p=$(if ($top) { $top } else { '-' })"
}
if ($FunctionsOnly) { return }

function Get-Mine { Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue }
function Get-RuleMerged($Rule) { ConvertTo-Merged @(($Rule | Get-NetFirewallAddressFilter).RemoteAddress) }
function Clear-Rule { $m = @(Get-Mine); $m | Remove-NetFirewallRule; $m.Count }
$step = 'read'
try {
    if (-not (Test-Path -LiteralPath $ConfigPath)) { Write-Result "no-config rule=$(@(Get-Mine).Count)" 0 }
    $cfg = @{}
    foreach ($l in Get-Content -LiteralPath $ConfigPath) { if ($l -match '^\s*(Known|Nets|Gw|Deny|Off)\s*=\s*(.*?)\s*$') { $cfg[$Matches[1]] = $Matches[2] } }
    if ("$($cfg['Off'])" -eq '1') { Write-Result "off removed=$(Clear-Rule)" 3 }
    $known = 0
    if (-not [int]::TryParse("$($cfg['Known'])", [ref]$known) -or $known -lt $minKnown) { Write-Result "bad-config known=$($cfg['Known'])" 2 }
    $nets = @("$($cfg['Nets'])" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $gws = @("$($cfg['Gw'])" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $badNet = Test-Nets $nets $gws
    if ($badNet) { Write-Result "bad-config $badNet" 2 }
    $tokens = @("$($cfg['Deny'])" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $step = 'vnc'
    $vnc = @(Get-NetFirewallRule -DisplayName $vncRule -ErrorAction SilentlyContinue | Get-NetFirewallAddressFilter | ForEach-Object { $_.RemoteAddress } | Where-Object { "$_" -ne 'Any' })
    $infra = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue |
        ForEach-Object { $_.DefaultIPGateway; $_.DHCPServer; $_.DNSServerSearchOrder } | Where-Object { $_ })
    $bad = Test-Deny $tokens $vnc $infra
    if ($bad) { Write-Result "bad-config deny=$bad n=$($tokens.Count)" 2 }
    $want = ConvertTo-Merged $tokens
    $step = 'self'
    $own = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { ConvertTo-IpInt "$($_.IPAddress)" } | Where-Object { $null -ne $_ })
    $self = @($own | Where-Object { $o = $_; @($want -split ';' | Where-Object { $p = $_ -split '-'; $o -ge [int64]$p[0] -and $o -le [int64]$p[1] }).Count }).Count
    $step = 'apply'
    $mine = @(Get-Mine)
    if ($mine.Count -eq 1 -and "$($mine[0].Enabled)" -eq 'True' -and "$($mine[0].Action)" -eq 'Block' -and "$($mine[0].Direction)" -eq 'Inbound' -and (Get-RuleMerged $mine[0]) -eq $want) {
        $r = 'ok'
    } else {
        $mine | Remove-NetFirewallRule
        New-NetFirewallRule -DisplayName $name -Direction Inbound -Action Block -Profile Any -Enabled True -RemoteAddress $tokens | Out-Null
        $now = @(Get-Mine)
        if ($now.Count -ne 1 -or (Get-RuleMerged $now[0]) -ne $want) {
            $now | Remove-NetFirewallRule
            Write-Result "verify-failed removed=$($now.Count)" 2
        }
        $r = 'set'
    }
    $step = 'log'
    # ค่า log เดิมก่อนแก้ครั้งแรก -> BackupDir (ย้อนกลับ: Set-NetFirewallProfile -Name <n> -LogBlocked <v> -LogMaxSizeKilobytes <kb>)
    $bk = if ($BackupDir) { Join-Path $BackupDir 'dd1-fwlog-before.txt' } else { '' }
    if ($bk -and -not (Test-Path -LiteralPath $bk)) {
        Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object { "$($_.Name) LogBlocked=$($_.LogBlocked) LogMaxSizeKilobytes=$($_.LogMaxSizeKilobytes)" } |
            Set-Content -LiteralPath $bk -Encoding ascii
    }
    # ขนาด log ขั้นต่ำ 16 MB (ค่าเริ่ม 4 MB หมุนเร็ว = นับขาด) ; profile ที่ตั้งใหญ่กว่าอยู่แล้วไม่ลด
    foreach ($p in @(Get-NetFirewallProfile -PolicyStore PersistentStore)) {
        $sz = [math]::Max([int64]$p.LogMaxSizeKilobytes, 16384)
        if ("$($p.LogBlocked)" -ne 'True' -or [int64]$p.LogMaxSizeKilobytes -lt 16384) { Set-NetFirewallProfile -Name $p.Name -LogBlocked True -LogMaxSizeKilobytes $sz }
    }
    $logOff = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.LogBlocked)" -ne 'True' }).Count
    $files = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { [Environment]::ExpandEnvironmentVariables("$($_.LogFileName)") } | Sort-Object -Unique)
    $files += @($files | ForEach-Object { "$_.old" })
    $step = 'count'
    $drop = Get-DropCount $want $files (Get-Date).AddHours(-24)
    $on = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.Enabled)" -eq 'True' }).Count
    $txt = "$r n=$($tokens.Count) k=$known drop24h=$drop fwon=$on/3"
    $warn = @()
    if ($self) { $warn += 'self-unknown' }
    if ($logOff) { $warn += "log-off=$logOff" }
    if ($warn.Count) { Write-Result "$txt $($warn -join ' ')" 3 }
    Write-Result $txt 0
} catch {
    Write-Result "error $step line $($_.InvocationInfo.ScriptLineNumber)" 1
}
