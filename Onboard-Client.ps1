<#
Onboard-Client.ps1 - ติดตั้งเครื่องลูกข่ายใหม่จาก USB (คู่กับโปรแกรมฝั่ง admin) ; เสียบ USB + รันครั้งเดียวจบ
รัน: คลิกขวา Onboard-Client.cmd บน USB -> Run as administrator
  แสดง MAC -> ถามชื่อ agent / group / รหัส -> รอ admin paste CLI แล้วพิมพ์ IP ที่จอง -> ติดตั้งเองจนจบ -> แสดง agent ID
ค่าที่ใช้ทุกเครื่อง (manager / รายชื่อ group / MSI) มาจาก onboard\site.json บน USB (ปุ่ม "เตรียม USB" ฝั่ง admin)
รหัสลงทะเบียนพิมพ์ตอนรัน (ซ่อนตัวอักษร) เขียนลง authd.pass เฉพาะช่วงลงทะเบียนแล้วลบ ไม่ผ่าน argv / log
-DryRun = แสดงลำดับขั้นโดยไม่แตะเครื่อง ; -Force = ติดตั้งทับเครื่องที่ลงทะเบียนแล้ว ; -LibOnly = โหลดฟังก์ชันอย่างเดียว (test)
#>
param([switch]$Force, [switch]$DryRun, [switch]$LibOnly, [string]$UsbDir = $PSScriptRoot)

$Dest = Join-Path $env:SystemDrive 'install-sysmon'
$AgentDir = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
$TaskName = 'SSJMUK Cyber Update'
$V1Name = 'v1_AgentInstallScript-sysmon-wazuh-activeresponse.ps1'
# ไฟล์ที่ต้องอยู่ในเครื่องก่อนรันครั้งแรก ; ที่เหลือ (ssjmuk-task, sysmon config, active-response, vnc ฯลฯ) v1 / run-ssjmuk-task.bat ดึงเอง
$NeedFiles = @($V1Name, 'run-ssjmuk-task.bat', 'setup-task-scheduler.ps1', 'setup-task-scheduler.bat', 'watchdog-task.ps1')
$Steps = @('guard', 'info', 'copy', 'network', 'msi', 'msiexec', 'authd', 'v1', 'enroll', 'cleanup', 'fleet-task', 'schedule', 'verify')

function Get-MacInfo([string]$Mac) {
    $h = ($Mac -replace '[\s:\-\.]', '').ToUpper()
    if ($h -notmatch '^[0-9A-F]{12}$') { return $null }
    # bit locally administered = Windows "Random hardware addresses" -> จองแล้ว MAC เปลี่ยนได้
    $rnd = (([Convert]::ToInt32($h.Substring(0, 2), 16) -band 2) -eq 2)
    return [pscustomobject]@{ mac = (($h -split '(..)' | Where-Object { $_ }) -join '-'); random = $rnd }
}

function Get-ClientAdapters {
    $r = @()
    foreach ($a in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.MacAddress })) {
        $ip = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Where-Object { $_.IPAddress -notlike '169.254.*' } | ForEach-Object { $_.IPAddress }) | Select-Object -First 1
        $m = Get-MacInfo $a.MacAddress
        if ($m) { $r += [ordered]@{ name = $a.Name; description = $a.InterfaceDescription; status = "$($a.Status)"; mac = $m.mac; ip = "$ip"; random = $m.random } }
    }
    return , $r
}
function Get-LanIps { return @((Get-ClientAdapters) | Where-Object { $_.status -eq 'Up' -and $_.ip } | ForEach-Object { $_.ip }) }

function Test-Ipv4([string]$Ip) {
    if ($Ip -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$') { return $false }
    return (@(1..4 | Where-Object { [int]$Matches[$_] -gt 255 }).Count -eq 0)
}

function Test-SiteJson($J) {
    $e = @()
    if ($J.schema -ne 2) { $e += 'site.json ไม่ใช่ schema 2 (เตรียม USB ใหม่)' }
    if ("$($J.manager)" -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{2,252}$') { $e += 'manager รูปแบบผิด' }
    if ("$($J.msi_name)" -notmatch '^wazuh-agent-[0-9.]+-\d+\.msi$') { $e += 'msi_name รูปแบบผิด' }
    if ("$($J.msi_sha256)" -notmatch '^[0-9a-f]{64}$') { $e += 'msi_sha256 รูปแบบผิด' }
    if (@($J.groups).Count -eq 0 -or @($J.groups | Where-Object { "$_" -notmatch '^[A-Za-z0-9_-]+(,[A-Za-z0-9_-]+)*$' }).Count) { $e += 'groups ว่าง / รูปแบบผิด' }
    return , $e
}

function Test-ClientAgentName([string]$Name) {
    if ($Name -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{2,40}$') { return 'ชื่อ agent ใช้ได้เฉพาะ A-Z a-z 0-9 . _ - ยาว 3-41 ตัว' }
    if ($Name -notmatch '(?i)(pc|laptop)') { return 'ชื่อ agent ต้องมี pc หรือ laptop' }
    return ''
}

function Read-AgentName([scriptblock]$Ask) {
    for ($i = 0; $i -lt 10; $i++) {
        $n = "$(& $Ask 'ชื่อ agent (ต้องมี pc หรือ laptop เช่น Somchai-pc-dell)')".Trim()
        $x = Test-ClientAgentName $n
        if (-not $x) { return $n }
        Write-Host "  $x" -ForegroundColor Yellow
    }
    throw 'ใส่ชื่อ agent ไม่ถูกเกิน 10 ครั้ง'
}

function Read-GroupChoice([string[]]$Groups, [scriptblock]$Ask) {
    for ($i = 0; $i -lt $Groups.Count; $i++) { Write-Host ('  {0,2}. {1}' -f ($i + 1), ($Groups[$i] -split ',')[0]) }
    for ($t = 0; $t -lt 10; $t++) {
        $a = "$(& $Ask 'เลขแผนก')".Trim()
        if ($a -match '^\d{1,3}$' -and [int]$a -ge 1 -and [int]$a -le $Groups.Count) { return $Groups[[int]$a - 1] }
        Write-Host "  พิมพ์เลข 1-$($Groups.Count)" -ForegroundColor Yellow
    }
    throw 'เลือกแผนกไม่ถูกเกิน 10 ครั้ง'
}

function Get-EnrollInfo([string]$ConfText) {
    # ชื่อ + group ที่ MSI เขียนไว้ใน <enrollment> ; ไม่ครบ = null (ให้ถามใหม่)
    if ($ConfText -notmatch '(?s)<enrollment>(.*?)</enrollment>') { return $null }
    $b = $Matches[1]
    $n = if ($b -match '<agent_name>\s*([^<]+?)\s*</agent_name>') { $Matches[1] } else { '' }
    $g = if ($b -match '<groups>\s*([^<]+?)\s*</groups>') { $Matches[1] } else { '' }
    if ((Test-ClientAgentName $n) -or $g -notmatch '^[A-Za-z0-9_-]+(,[A-Za-z0-9_-]+)*$') { return $null }
    return [pscustomobject]@{ name = $n; groups = $g }
}

function Get-AuthdPassPath([string]$ConfText, [string]$Dir) {
    # ossec.conf <authorization_pass_path> (ค่าเริ่ม authd.pass ในโฟลเดอร์ agent) ; ห้าม .. ออกนอกโฟลเดอร์
    $p = 'authd.pass'
    if ($ConfText -match '<authorization_pass_path>\s*([^<]+?)\s*</authorization_pass_path>') { $p = $Matches[1] }
    if ($p -match '\.\.') { return $null }
    if ([IO.Path]::IsPathRooted($p)) { return $p }
    return (Join-Path $Dir $p)
}

function Get-AgentIdFromKeys([string]$Text) {
    foreach ($l in ($Text -split "`r?`n")) { if ($l -match '^\s*(\d{3,})\s+\S+') { return $Matches[1] } }
    return ''
}

function Get-MsiArgs([string]$Msi, [string]$Manager, [string]$AgentName, [string]$Groups, [string]$LogPath) {
    # ไม่มีรหัสใน argv (Sysmon EID 1 / 4688 เก็บ CommandLine เข้า Wazuh) - agent อ่านจาก authd.pass ตอนลงทะเบียน
    return @('/i', "`"$Msi`"", '/q', "WAZUH_MANAGER=`"$Manager`"", "WAZUH_AGENT_NAME=`"$AgentName`"",
        "WAZUH_AGENT_GROUP=`"$Groups`"", '/l*v', "`"$LogPath`"")
}

function Copy-NeedFiles([string]$Src, [string]$Dst) {
    $miss = @($NeedFiles | Where-Object { -not (Test-Path -LiteralPath (Join-Path $Src $_)) })
    if ($miss.Count) { throw "USB ขาดไฟล์: $($miss -join ', ') - เตรียม USB ใหม่" }
    [void](New-Item -ItemType Directory -Force -Path $Dst)
    foreach ($f in $NeedFiles) { Copy-Item -LiteralPath (Join-Path $Src $f) -Destination (Join-Path $Dst $f) -Force -ErrorAction Stop }
}

function Test-SamePath([string]$A, [string]$B) { return ([IO.Path]::GetFullPath($A).TrimEnd('\') -ieq [IO.Path]::GetFullPath($B).TrimEnd('\')) }

function Test-ResultOk([string]$AgentId, $Checks) { return ($AgentId -ne '' -and @($Checks | Where-Object { $_.status -ne 'ok' }).Count -eq 0) }

function Test-SysmonChannel([string[]]$Texts) {
    # channel มาจาก ossec.conf (v1) หรือ shared agent.conf ของ group ที่ manager ส่งมา
    return (@($Texts | Where-Object { $_ -match 'Microsoft-Windows-Sysmon/Operational' }).Count -gt 0)
}

function Test-TcpPort([string]$HostName, [int]$Port, [int]$TimeoutMs = 4000) {
    $c = New-Object Net.Sockets.TcpClient
    try { $t = $c.BeginConnect($HostName, $Port, $null, $null); return ($t.AsyncWaitHandle.WaitOne($TimeoutMs) -and $c.Connected) }
    catch { return $false } finally { $c.Close() }
}

function Test-IsAdmin { return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }

function Write-SecretFile([string]$Path, [string]$Value) {
    # ACL เฉพาะ SYSTEM + Administrators ก่อนใส่ค่า - ไม่พึ่ง ACL ที่สืบทอดจากโฟลเดอร์ ; ลบทิ้งหลังลงทะเบียน
    [IO.File]::WriteAllText($Path, '')
    $acl = New-Object Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $id = New-Object Security.Principal.SecurityIdentifier($sid)
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'Allow')))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
    [IO.File]::WriteAllText($Path, $Value, (New-Object Text.ASCIIEncoding))
}

if ($LibOnly) { return }

# ===================== main =====================
$OnbDir = Join-Path $UsbDir 'onboard'
$script:LogPath = $null
function Write-Log([string]$Msg, [string]$Color = 'Gray') {
    $line = '{0} {1}' -f (Get-Date).ToString('HH:mm:ss'), $Msg
    Write-Host $line -ForegroundColor $Color
    if ($script:LogPath) { Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8 }
}
function Save-LogToUsb {
    # เก็บสำเนา log ไว้บน USB (ไม่มีรหัส) ; ถอด USB ไปแล้วก็ไม่เป็นไร ตัวจริงอยู่ใน logs\ ของเครื่อง
    if (-not $script:AgentName) { return }
    try { Copy-Item -LiteralPath $script:LogPath -Destination (Join-Path $OnbDir "$($script:AgentName).onboard.log") -Force -ErrorAction Stop } catch { Write-Log "  copy log ลง USB ไม่ได้ (ดูที่ $($script:LogPath))" }
}
$script:Started = $false; $script:AgentName = ''; $script:Groups = ''; $script:Ip = ''
function Stop-Onboard([string]$Msg) {
    Write-Log "หยุด: $Msg" Red
    if ($script:Started) {
        Write-Log 'แก้แล้วรัน Onboard-Client.cmd ซ้ำได้ ; ถ้าจะพักไว้ก่อน ที่เครื่อง admin กดปุ่ม 2 แล้ว paste CLI ปิด policy ชั่วคราว' Yellow
        Save-LogToUsb
    }
    exit 1
}

if (Test-SamePath $UsbDir $Dest) { Stop-Onboard "รันจาก $Dest ไม่ได้ - รัน Onboard-Client.cmd จาก USB" }
$sf = Join-Path $OnbDir 'site.json'
if (-not (Test-Path -LiteralPath $sf)) { Stop-Onboard "ไม่พบ $sf - USB ยังไม่ได้เตรียม: ที่เครื่อง admin เปิดโปรแกรมแล้วกด 'เตรียม USB' (ทำครั้งเดียว)" }
try { $J = [IO.File]::ReadAllText($sf, [Text.Encoding]::UTF8) | ConvertFrom-Json } catch { Stop-Onboard "อ่าน $sf ไม่ได้: $($_.Exception.Message)" }
$errs = Test-SiteJson $J
if ($errs.Count) { Stop-Onboard ($errs -join ' ; ') }
if (-not $DryRun -and -not (Test-IsAdmin)) { Stop-Onboard 'ต้อง Run as administrator (คลิกขวา Onboard-Client.cmd)' }
$stamp = (Get-Date).ToString('yyyyMMdd-HHmm')
if ($DryRun) { $script:LogPath = Join-Path $env:TEMP "onboard-dryrun-$stamp.log" }
else { [void](New-Item -ItemType Directory -Force -Path (Join-Path $Dest 'logs')); $script:LogPath = Join-Path $Dest "logs\onboard-$stamp.log" }
Write-Log "ติดตั้งเครื่องใหม่$(if ($DryRun) { ' [dry-run ไม่แตะเครื่อง]' })" Cyan

$checks = @(); $agentId = ''; $authd = $null; $pw = $null; $hasSvc = $false
function Invoke-Step([string]$Name, [scriptblock]$Do) {
    Write-Log "STEP $([array]::IndexOf($Steps, $Name) + 1) $Name" Cyan
    if ($DryRun) { return }
    $script:Started = $true
    & $Do
}
function Add-Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    $script:checks += [pscustomobject]@{ name = $Name; status = $(if ($Ok) { 'ok' } else { 'fail' }); detail = $Detail }
    Write-Log ('  {0,-12} {1} {2}' -f $Name, $(if ($Ok) { 'ok' } else { 'FAIL' }), $Detail) $(if ($Ok) { 'Green' } else { 'Red' })
}

# guard ก่อนทุกอย่าง: เครื่องที่มี agent แล้วต้องไม่ถูกเขียนทับไฟล์ใด ๆ
Invoke-Step 'guard' {
    $svc = Get-Service WazuhSvc -ErrorAction SilentlyContinue
    $keys = Join-Path $AgentDir 'client.keys'
    $id = if (Test-Path -LiteralPath $keys) { Get-AgentIdFromKeys ([IO.File]::ReadAllText($keys)) } else { '' }
    if ($svc -and $id -and -not $Force) { Stop-Onboard "เครื่องนี้ลงทะเบียนแล้ว (agent ID $id) - ถ้าตั้งใจลงใหม่ รันด้วย -Force" }
    $script:hasSvc = [bool]$svc
}
Invoke-Step 'info' {
    $ask = { param($m) Read-Host $m }
    $ad = Get-ClientAdapters
    if ($ad.Count -eq 0) { Stop-Onboard 'ไม่พบการ์ดแลนแบบ physical' }
    Write-Log 'MAC / IP ของเครื่องนี้ (ใช้ MAC ของการ์ดที่จะต่อประจำ):' Yellow
    foreach ($a in $ad) {
        Write-Log ('  {0}  {1,-15} {2}{3}{4}' -f $a.mac, $a.ip, $a.name, $(if ($a.status -eq 'Up') { '  <- ต่ออยู่ตอนนี้' }), $(if ($a.random) { '  ! MAC สุ่ม' })) $(if ($a.status -eq 'Up') { 'White' } else { 'DarkGray' })
    }
    if (@($ad | Where-Object { $_.random -and $_.status -eq 'Up' }).Count) { Write-Log 'เตือน: MAC แบบสุ่มจองแล้วเปลี่ยนได้ -> Settings > Network > Wi-Fi > Random hardware addresses = Off แล้วรันใหม่' Yellow }
    # ลงค้างรอบก่อน: ชื่อ + group ฝังใน ossec.conf แล้ว (ข้าม MSI) -> ใช้ค่าเดิม ไม่ถามซ้ำให้ขัดกัน
    $conf = Join-Path $AgentDir 'ossec.conf'
    $old = if ($script:hasSvc -and (Test-Path -LiteralPath $conf)) { Get-EnrollInfo ([IO.File]::ReadAllText($conf)) } else { $null }
    if ($old) {
        $script:AgentName = $old.name; $script:Groups = $old.groups
        Write-Log "ใช้ชื่อ / group จากการติดตั้งที่ค้างไว้ (จะเปลี่ยน = ถอน Wazuh Agent ก่อน)" Yellow
    } else {
        do {
            $script:AgentName = Read-AgentName $ask
            $script:Groups = Read-GroupChoice @($J.groups) $ask
            $c = Read-Host "ชื่อ $($script:AgentName) / group $($script:Groups)  ถูกไหม (Enter = ใช่ , N = พิมพ์ใหม่)"
        } while ("$c".Trim() -ieq 'n')
    }
    $s = Read-Host -AsSecureString 'รหัสลงทะเบียน Wazuh (ตัวอักษรไม่แสดง)'
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
    try { $script:pw = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
    if ([string]::IsNullOrWhiteSpace($script:pw)) { Stop-Onboard 'ไม่ได้ใส่รหัส' }
    Write-Log "agent $($script:AgentName)  group $($script:Groups)" White
    Write-Log 'ที่เครื่อง admin ตอนนี้: พิมพ์ MAC ข้างบน + ชื่อ agent + แผนก + IP ที่จอง -> ปุ่ม 1 สร้าง CLI -> paste ชุด 1' Yellow
}
Invoke-Step 'copy' {
    try { Copy-NeedFiles $UsbDir $Dest } catch { Stop-Onboard $_.Exception.Message }
    Write-Log "  copy $($NeedFiles.Count) ไฟล์ -> $Dest"
}
Invoke-Step 'network' {
    $need = @(@($J.manager, 1514), @($J.manager, 1515), @('raw.githubusercontent.com', 443), @('download.sysinternals.com', 443))
    $want = ''; $pass = $false
    for ($try = 1; $try -le 30 -and -not $pass; $try++) {
        $q = if ($want) { "Enter = ลอง $want อีกครั้ง , หรือพิมพ์ IP ใหม่ , Q = หยุด" } else { 'paste CLI ชุด 1 เสร็จแล้ว พิมพ์ IP ที่จองให้เครื่องนี้ (Q = หยุด)' }
        $a = "$(Read-Host $q)".Trim()
        if ($a -ieq 'q') { Stop-Onboard 'หยุดก่อนติดตั้ง (ยังไม่ได้ลง Wazuh)' }
        if ($a) { if (Test-Ipv4 $a) { $want = $a } else { Write-Log '  รูปแบบ IP ไม่ถูก' Yellow; continue } }
        if (-not $want) { continue }
        if ((Get-LanIps) -notcontains $want) {
            Write-Log '  ขอ IP ใหม่จาก DHCP (release / renew)...'
            & ipconfig.exe /release | Out-Null
            & ipconfig.exe /renew | Out-Null
            for ($i = 0; $i -lt 10 -and (Get-LanIps) -notcontains $want; $i++) { Start-Sleep -Seconds 2 }
        }
        $ips = @(Get-LanIps)
        if ($ips -notcontains $want) { Write-Log "  เครื่องได้ IP '$($ips -join ', ')' ไม่ใช่ $want -> ตรวจว่า paste ชุด 1 แล้ว และ MAC ที่จองตรงกับการ์ดที่ต่ออยู่" Yellow; continue }
        $bad = @()
        foreach ($n in $need) { $ok = Test-TcpPort $n[0] $n[1]; Write-Log ('  {0}:{1} {2}' -f $n[0], $n[1], $(if ($ok) { 'ok' } else { 'ไม่ผ่าน' })); if (-not $ok) { $bad += "$($n[0]):$($n[1])" } }
        if ($bad.Count) { Write-Log "  IP ถูกแล้ว แต่ต่อไม่ได้: $($bad -join ', ') -> ตรวจว่า paste ชุด 1 ครบถึงส่วน policy" Yellow; continue }
        $pass = $true
    }
    if (-not $pass) { Stop-Onboard 'เครือข่ายยังไม่พร้อม' }
    $script:Ip = $want
    Write-Log "  IP $want ใช้ได้ - จากนี้โปรแกรมทำเองจนจบ" Green
}
Invoke-Step 'msi' {
    $script:msi = Join-Path $UsbDir $J.msi_name
    if (-not (Test-Path -LiteralPath $script:msi)) { Stop-Onboard "ไม่พบ $($J.msi_name) บน USB" }
    $h = (Get-FileHash -LiteralPath $script:msi -Algorithm SHA256).Hash.ToLower()
    if ($h -ne $J.msi_sha256) { Stop-Onboard "SHA256 ของ MSI ไม่ตรงที่ admin บันทึก ($($h.Substring(0, 12))...)" }
    $sig = Get-AuthenticodeSignature -LiteralPath $script:msi
    if ($sig.Status -ne 'Valid' -or "$($sig.SignerCertificate.Subject)" -notmatch 'Wazuh') { Stop-Onboard "ลายเซ็น MSI ไม่ผ่าน ($($sig.Status))" }
    Write-Log "  MSI ok: $(Split-Path -Leaf $script:msi) ลายเซ็น Wazuh"
}
Invoke-Step 'msiexec' {
    if ($script:hasSvc) { Write-Log '  มี WazuhSvc อยู่แล้ว ข้ามการติดตั้ง MSI'; return }
    $p = Start-Process msiexec.exe -ArgumentList (Get-MsiArgs $script:msi $J.manager $script:AgentName $script:Groups (Join-Path $Dest "logs\onboard-msi-$stamp.log")) -Wait -PassThru
    if ($p.ExitCode -notin 0, 3010) { Stop-Onboard "msiexec exit $($p.ExitCode) - ดู logs\onboard-msi-$stamp.log" }
    Write-Log "  msiexec exit $($p.ExitCode)"
}
try {
    Invoke-Step 'authd' {
        $conf = Join-Path $AgentDir 'ossec.conf'
        $script:authd = Get-AuthdPassPath $(if (Test-Path -LiteralPath $conf) { [IO.File]::ReadAllText($conf) } else { '' }) $AgentDir
        if (-not $script:authd) { Stop-Onboard 'authorization_pass_path ใน ossec.conf ผิดรูปแบบ' }
        Write-SecretFile $script:authd $script:pw
        $script:pw = $null
        Write-Log "  เขียนรหัสลง $(Split-Path -Leaf $script:authd) ชั่วคราว (SYSTEM + Administrators)"
    }
    Invoke-Step 'v1' {
        $ErrorActionPreference = 'Continue'; $global:LASTEXITCODE = 0
        & (Join-Path $Dest $V1Name) *>&1 | ForEach-Object { Write-Log "  v1: $_" }
        if ($LASTEXITCODE -ne 0) { Write-Log "  v1 exit $LASTEXITCODE (ตรวจต่อที่ขั้น enroll / verify)" Yellow }
        if ((Get-Service WazuhSvc -ErrorAction SilentlyContinue).Status -ne 'Running') { Start-Service WazuhSvc -ErrorAction SilentlyContinue }
    }
    Invoke-Step 'enroll' {
        $keys = Join-Path $AgentDir 'client.keys'
        for ($i = 0; $i -lt 30 -and -not $script:agentId; $i++) {
            Start-Sleep -Seconds 3
            if (Test-Path -LiteralPath $keys) { $script:agentId = Get-AgentIdFromKeys ([IO.File]::ReadAllText($keys)) }
        }
        if ($script:agentId) { Write-Log "  ลงทะเบียนแล้ว agent ID $($script:agentId)" Green }
        else {
            Write-Log '  ไม่ได้ client.keys ใน 90 วินาที - บรรทัด error ล่าสุดของ ossec.log:' Red
            $ol = Join-Path $AgentDir 'ossec.log'
            if (Test-Path -LiteralPath $ol) { Get-Content -LiteralPath $ol -Tail 300 | Where-Object { $_ -match 'ERROR|enroll|authd|Invalid|Duplicate' } | Select-Object -Last 8 | ForEach-Object { Write-Log "    $_" } }
        }
    }
} finally {
    Invoke-Step 'cleanup' {
        $script:pw = $null
        if ($script:authd -and (Test-Path -LiteralPath $script:authd)) { Remove-Item -LiteralPath $script:authd -Force }
        Write-Log "  ลบไฟล์รหัสแล้ว: $(-not ($script:authd -and (Test-Path -LiteralPath $script:authd)))"
    }
}
if ($agentId -or $DryRun) {
    Invoke-Step 'fleet-task' {
        Write-Log '  รัน run-ssjmuk-task.bat (ใช้เวลาหลายนาที ; ล็อก ACL โฟลเดอร์ + CA FortiGate + ตั้งค่าฟลีต)'
        & cmd.exe /c "`"$(Join-Path $Dest 'run-ssjmuk-task.bat')`""
        Write-Log "  run-ssjmuk-task.bat exit $LASTEXITCODE"
    }
    Invoke-Step 'schedule' {
        if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { Write-Log "  มี task '$TaskName' แล้ว"; return }
        & (Join-Path $Dest 'setup-task-scheduler.ps1') *>&1 | ForEach-Object { Write-Log "  task: $_" }
    }
}
Invoke-Step 'verify' {
    Add-Check 'enroll' ([bool]$agentId) $(if ($agentId) { "ID $agentId" } else { 'ไม่มี client.keys' })
    Add-Check 'authd.pass' (-not ($authd -and (Test-Path -LiteralPath $authd))) 'ต้องไม่เหลือไฟล์รหัส'
    Add-Check 'WazuhSvc' ((Get-Service WazuhSvc -ErrorAction SilentlyContinue).Status -eq 'Running')
    Add-Check 'Sysmon' (@(Get-Service Sysmon64, Sysmon -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' }).Count -gt 0)
    $cf = @((Join-Path $AgentDir 'ossec.conf'), (Join-Path $AgentDir 'shared\agent.conf')) | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { [IO.File]::ReadAllText($_) }
    Add-Check 'sysmon-log' (Test-SysmonChannel @($cf)) 'channel Sysmon ใน ossec.conf / shared agent.conf'
    Add-Check 'task' ([bool](Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue))
    $ok = Test-ResultOk $agentId $checks
    Write-Log '----------------------------------------'
    Write-Log "ผล: $(if ($ok) { 'สำเร็จ' } else { 'ไม่สำเร็จ' })   agent $($script:AgentName)   ID $agentId   IP $($script:Ip)" $(if ($ok) { 'Green' } else { 'Red' })
    Write-Log $(if ($ok) { 'ถอด USB ได้เลย -> ที่เครื่อง admin กดปุ่ม 2 ตรวจผลติดตั้ง' } else { 'ดูบรรทัด FAIL ข้างบน ; ที่เครื่อง admin กดปุ่ม 2 ตรวจผลติดตั้ง' }) Cyan
    Save-LogToUsb
}
if ($DryRun) { Write-Log 'dry-run จบ (ไม่ได้แตะเครื่อง)' Cyan }
