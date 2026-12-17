# บล็อกขาเข้าจากเครื่องที่ลง Wazuh ไม่ได้ ด้วย Windows Firewall (18 ธ.ค. 69) ; รันทุกวัน ปรับ rule ให้ตรงรายชื่อ
# รายชื่อมาจาก Wazuh shared (group WindowClient) ไม่อยู่ใน repo public : Block=<ip>,<ip>  Except=<agent id>,<agent id>
# Block= ว่าง -> ลบ rule ; ไม่มีไฟล์ -> ไม่แตะ rule เดิม ; IP ของเครื่องตัวเองอยู่ในรายชื่อ = ลง agent แล้ว ต้องเอาออก (exit 3)
# RemoteAddress ว่าง / Any = บล็อกทุกเครื่อง (รวม VNC) -> ตรวจรูปแบบก่อนสร้าง + อ่านกลับหลังสร้าง ไม่ตรง = ลบทิ้ง
# ย้อนกลับทั้งฟลีต: Block= ว่าง ; รายเครื่อง: Remove-NetFirewallRule -DisplayName 'SSJMUK Isolate Inbound'
param(
    [string]$ResultPath, [string]$BackupDir,
    [string]$ConfigPath = "${env:ProgramFiles(x86)}\ossec-agent\shared\ssjmuk-isolate.conf",
    [string]$KeysPath = "${env:ProgramFiles(x86)}\ossec-agent\client.keys"
)
$ErrorActionPreference = 'Stop'
$name = 'SSJMUK Isolate Inbound'
$maxIps = 30
function Write-Result([string]$Text, [int]$Code) {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $Text
    exit $Code
}
# PS 5.1: ผู้เรียกต้องครอบ @( ) เอง (ผลตัวเดียวถูกแกะ .Count ใช้ไม่ได้)
function Get-Mine { Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue }
function Get-Addr($Rule) { @(($Rule | Get-NetFirewallAddressFilter).RemoteAddress | ForEach-Object { "$_" -replace '/(32|255\.255\.255\.255)$' } | Sort-Object) -join ',' }
$step = 'read'
try {
    if (-not (Test-Path -LiteralPath $ConfigPath)) { Write-Result "no-config rule=$(@(Get-Mine).Count)" 0 }
    $cfg = @{}
    foreach ($l in Get-Content -LiteralPath $ConfigPath) { if ($l -match '^\s*(Block|Except)\s*=\s*(.*?)\s*$') { $cfg[$Matches[1]] = $Matches[2] } }
    if (-not $cfg.ContainsKey('Block')) { Write-Result 'bad-config no Block line' 2 }
    $ips = @($cfg['Block'] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique)
    $bad = @($ips | Where-Object { $_ -notmatch '^192\.168\.(10|20|32|33)\.([1-9]\d?|1\d\d|2[0-4]\d|25[0-4])$' -or $_ -match '^192\.168\.(10|20|33)\.1$' })
    if ($bad.Count -or $ips.Count -gt $maxIps) { Write-Result "bad-config invalid=$($bad.Count) total=$($ips.Count)" 2 }
    $id = if ("$(Get-Content -LiteralPath $KeysPath -TotalCount 1 -ErrorAction SilentlyContinue)" -match '^\s*(\d{3,})\s') { $Matches[1] } else { '' }
    $step = 'self'
    $own = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)" })
    $self = @($ips | Where-Object { $own -contains $_ }).Count
    $step = 'apply'
    $mine = @(Get-Mine)
    $except = $id -and (@($cfg['Except'] -split ',' | ForEach-Object { $_.Trim() }) -contains $id)
    if ($except -or -not $ips.Count) {
        $mine | Remove-NetFirewallRule
        Write-Result "$(if ($except) { 'except' } else { 'empty' }) removed=$($mine.Count)" 0
    }
    $want = $ips -join ','
    $same = $mine.Count -eq 1 -and "$($mine[0].Enabled)" -eq 'True' -and "$($mine[0].Action)" -eq 'Block' -and "$($mine[0].Direction)" -eq 'Inbound' -and (Get-Addr $mine[0]) -eq $want
    if (-not $same) {
        $mine | Remove-NetFirewallRule
        New-NetFirewallRule -DisplayName $name -Direction Inbound -Action Block -Profile Any -Enabled True -RemoteAddress $ips | Out-Null
        $step = 'verify'
        $now = @(Get-Mine)
        if ($now.Count -ne 1 -or (Get-Addr $now[0]) -ne $want) {
            $now | Remove-NetFirewallRule
            Write-Result "verify-failed removed=$($now.Count)" 2
        }
    }
    $on = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.Enabled)" -eq 'True' }).Count
    $txt = "$(if ($same) { 'ok' } else { 'set' }) n=$($ips.Count) fwon=$on/3"
    if ($self) { Write-Result "$txt self-listed" 3 }
    Write-Result $txt 0
} catch {
    Write-Result "error $step line $($_.InvocationInfo.ScriptLineNumber)" 1
}
