# บล็อกขาเข้าด้วย Windows Firewall ของเครื่องในฟลีต (18 ธ.ค. 69) ; รันทุกวัน ปรับ rule ให้ตรงรายชื่อ ; 2 รายการ แยกข้อยกเว้นกัน
# รายชื่อมาจาก Wazuh shared (group WindowClient) ไม่อยู่ใน repo public :
#   Block=<ip>,<ip>  Except=<agent id>   = เครื่องที่ลง Wazuh ไม่ได้ ; ยกเว้นเฉพาะ PC กลางของกลุ่มนั้น
#   Contain=<ip>,<ip>  ContainIds=<agent id>,<agent id>   = เครื่องที่มี agent แต่ติดของเสี่ยง (เคส KMSpico 2026-12-18) ;
#   ยกเว้นเครื่องที่ชื่อ agent มี center และเครื่องที่ IP อยู่ในวง VL10 / VL20 host .10-.100 (แชร์ printer ; user 18 ธ.ค. 69)
# รายการว่าง -> ลบ rule ; ไม่มีไฟล์ -> ไม่แตะ rule เดิม ; exit 3 (WARN):
#   self-listed = IP ตัวเองอยู่ใน Block (ลง agent แล้ว ต้องเอาออก) ; contain-moved = เครื่องใน ContainIds แต่ IP ไม่อยู่ใน Contain (หลุดการกัก) ;
#   contain-self-listed = IP ตัวเองอยู่ใน Contain แต่ไม่ใช่เครื่องใน ContainIds (IP ไปตกเครื่องปกติ)
# RemoteAddress ว่าง / Any = บล็อกทุกเครื่อง (รวม VNC) -> ตรวจรูปแบบก่อนสร้าง + อ่านกลับหลังสร้าง ไม่ตรง = ลบทิ้ง
# ย้อนกลับทั้งฟลีต: ให้รายการว่าง ; รายเครื่อง: Remove-NetFirewallRule -DisplayName 'SSJMUK Isolate Inbound','SSJMUK Isolate Contain'
param(
    [string]$ResultPath, [string]$BackupDir,
    [string]$ConfigPath = "${env:ProgramFiles(x86)}\ossec-agent\shared\ssjmuk-isolate.conf",
    [string]$KeysPath = "${env:ProgramFiles(x86)}\ossec-agent\client.keys"
)
$ErrorActionPreference = 'Stop'
$name = 'SSJMUK Isolate Inbound'
$cname = 'SSJMUK Isolate Contain'
$maxIps = 30
function Write-Result([string]$Text, [int]$Code) {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $Text
    exit $Code
}
# PS 5.1: ผู้เรียกต้องครอบ @( ) เอง (ผลตัวเดียวถูกแกะ .Count ใช้ไม่ได้)
function Get-Mine([string]$N) { Get-NetFirewallRule -DisplayName $N -ErrorAction SilentlyContinue }
function Get-Addr($Rule) { @(($Rule | Get-NetFirewallAddressFilter).RemoteAddress | ForEach-Object { "$_" -replace '/(32|255\.255\.255\.255)$' } | Sort-Object) -join ',' }
function Get-List([string]$V) { @($V -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique) }
function Get-Bad($Ips) { @($Ips | Where-Object { $_ -notmatch '^192\.168\.(10|20|32|33)\.([1-9]\d?|1\d\d|2[0-4]\d|25[0-4])$' -or $_ -match '^192\.168\.(10|20|33)\.1$' }).Count }
# ตรงอยู่แล้ว = ok ; ไม่ตรง = ลบ + สร้างใหม่ + อ่านกลับ ; อ่านกลับไม่ตรง = ลบทิ้ง (ไม่ปล่อย rule ที่อาจบล็อกทุกเครื่อง)
function Sync-Rule([string]$N, [string[]]$Ips) {
    $mine = @(Get-Mine $N)
    $want = $Ips -join ','
    if ($mine.Count -eq 1 -and "$($mine[0].Enabled)" -eq 'True' -and "$($mine[0].Action)" -eq 'Block' -and "$($mine[0].Direction)" -eq 'Inbound' -and (Get-Addr $mine[0]) -eq $want) { return 'ok' }
    $mine | Remove-NetFirewallRule
    New-NetFirewallRule -DisplayName $N -Direction Inbound -Action Block -Profile Any -Enabled True -RemoteAddress $Ips | Out-Null
    $now = @(Get-Mine $N)
    if ($now.Count -ne 1 -or (Get-Addr $now[0]) -ne $want) {
        $now | Remove-NetFirewallRule
        return "verify-failed removed=$($now.Count)"
    }
    'set'
}
function Clear-Rule([string]$N) { $m = @(Get-Mine $N); $m | Remove-NetFirewallRule; $m.Count }
$step = 'read'
try {
    if (-not (Test-Path -LiteralPath $ConfigPath)) { Write-Result "no-config rule=$(@(Get-Mine $name).Count) c=$(@(Get-Mine $cname).Count)" 0 }
    $cfg = @{}
    foreach ($l in Get-Content -LiteralPath $ConfigPath) { if ($l -match '^\s*(Block|Except|Contain|ContainIds)\s*=\s*(.*?)\s*$') { $cfg[$Matches[1]] = $Matches[2] } }
    if (-not $cfg.ContainsKey('Block')) { Write-Result 'bad-config no Block line' 2 }
    $ips = @(Get-List $cfg['Block'])
    $cips = @(Get-List $cfg['Contain'])
    $cids = @(Get-List $cfg['ContainIds'])
    $bad = Get-Bad $ips
    if ($bad -or $ips.Count -gt $maxIps) { Write-Result "bad-config invalid=$bad total=$($ips.Count)" 2 }
    $bad = (Get-Bad $cips) + @($cids | Where-Object { $_ -notmatch '^\d{3,}$' }).Count
    if ($bad -or $cips.Count -gt $maxIps -or $cips.Count -ne $cids.Count) { Write-Result "bad-config contain invalid=$bad ip=$($cips.Count) id=$($cids.Count)" 2 }
    # client.keys = <id> <name> <ip> <key> : ใช้แค่ id กับชื่อ ไม่พิมพ์ชื่อ / key
    $first = "$(Get-Content -LiteralPath $KeysPath -TotalCount 1 -ErrorAction SilentlyContinue)"
    $id = if ($first -match '^\s*(\d{3,})\s') { $Matches[1] } else { '' }
    $agentName = if ($first -match '^\s*\d{3,}\s+(\S+)') { $Matches[1] } else { '' }
    $step = 'self'
    $own = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)" })
    $self = @($ips | Where-Object { $own -contains $_ }).Count
    $cselfIp = @($cips | Where-Object { $own -contains $_ }).Count
    $cselfId = $id -and ($cids -contains $id)
    $inRange = @($own | Where-Object { $_ -match '^192\.168\.(10|20)\.(\d{1,3})$' -and [int]$Matches[2] -ge 10 -and [int]$Matches[2] -le 100 }).Count
    $step = 'apply'
    $except = $id -and (@(Get-List $cfg['Except']) -contains $id)
    if ($except -or -not $ips.Count) {
        $b = "$(if ($except) { 'except' } else { 'empty' }) removed=$(Clear-Rule $name)"
    } else {
        $r = Sync-Rule $name $ips
        if ($r -like 'verify-failed*') { Write-Result $r 2 }
        $b = "$r n=$($ips.Count)"
    }
    $step = 'contain'
    $cwant = @($cips | Where-Object { $own -notcontains $_ })
    if ($agentName -match 'center' -or $inRange) {
        $c = "c=exc-$(Clear-Rule $cname)"
    } elseif (-not $cwant.Count) {
        $c = "c=0-$(Clear-Rule $cname)"
    } else {
        $r = Sync-Rule $cname $cwant
        if ($r -like 'verify-failed*') { Write-Result "$b c=$r" 2 }
        $c = "c=$r$($cwant.Count)"
    }
    $on = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.Enabled)" -eq 'True' }).Count
    $txt = "$b $c fwon=$on/3"
    $warn = @()
    if ($self) { $warn += 'self-listed' }
    if ($cselfId -and -not $cselfIp) { $warn += 'contain-moved' }
    if ($cselfIp -and -not $cselfId) { $warn += 'contain-self-listed' }
    if ($warn.Count) { Write-Result "$txt $($warn -join ' ')" 3 }
    Write-Result $txt 0
} catch {
    Write-Result "error $step line $($_.InvocationInfo.ScriptLineNumber)" 1
}
