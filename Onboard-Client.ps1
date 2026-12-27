<#
Onboard-Client.ps1 - ติดตั้งเครื่องลูกข่ายใหม่จาก USB (คู่กับโปรแกรมฝั่ง admin) ; เสียบ USB + รันครั้งเดียวจบ
รัน: คลิกขวา Onboard-Client.cmd (บน USB หรือ copy ทั้งโฟลเดอร์ไปไว้ C:\install-sysmon ก่อนก็ได้) -> Run as administrator
  แสดง MAC -> ถามชื่อ agent / group / รหัส -> รอ admin paste CLI แล้วพิมพ์ IP ที่จอง -> ติดตั้งเองจนจบ -> แสดง agent ID
ค่าที่ใช้ทุกเครื่อง (manager / fileserver / รายชื่อ group / MSI / Sysmon.zip) มาจาก onboard\site.json บน USB (ปุ่ม "เตรียม USB" ฝั่ง admin)
รหัสลงทะเบียนพิมพ์ตอนรัน (ซ่อนตัวอักษร) เขียนลง authd.pass เฉพาะช่วงลงทะเบียนแล้วลบ ไม่ผ่าน argv / log
-DryRun = แสดงลำดับขั้นโดยไม่แตะเครื่อง ; -Force = ติดตั้งทับเครื่องที่ลงทะเบียนแล้ว ; -LibOnly = โหลดฟังก์ชันอย่างเดียว (test)
#>
param([switch]$Force, [switch]$DryRun, [switch]$LibOnly, [string]$UsbDir = $PSScriptRoot)

$Dest = Join-Path $env:SystemDrive 'install-sysmon'
$AgentDir = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
$TaskName = 'SSJMUK Cyber Update'
$V1Name = 'v1_AgentInstallScript-sysmon-wazuh-activeresponse.ps1'
# ไฟล์ที่ต้องอยู่ในเครื่องก่อนรันครั้งแรก ; ที่เหลือ (ssjmuk-task, sysmon config, active-response, vnc ฯลฯ) v1 / run-ssjmuk-task.bat ดึงเอง
$NeedFiles = @($V1Name, 'run-ssjmuk-task.bat', 'setup-task-scheduler.ps1', 'setup-task-scheduler.bat', 'watchdog-task.ps1',
    'Install-FortiGateCA.ps1', 'Fortinet_CA_SSL.cer')
$Steps = @('guard', 'info', 'copy', 'network', 'ca', 'msi', 'msiexec', 'authd', 'v1', 'enroll', 'cleanup', 'fleet-task', 'schedule', 'verify')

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
    if ($J.schema -ne 3) { $e += 'site.json is not schema 3 (prepare the USB again)' }
    if ("$($J.manager)" -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{2,252}$') { $e += 'site.json: bad manager' }
    if ("$($J.msi_name)" -notmatch '^wazuh-agent-[0-9.]+-\d+\.msi$') { $e += 'site.json: bad msi_name' }
    if ("$($J.msi_sha256)" -notmatch '^[0-9a-f]{64}$') { $e += 'site.json: bad msi_sha256' }
    if ("$($J.sysmon_sha256)" -notmatch '^[0-9a-f]{64}$') { $e += 'site.json: bad sysmon_sha256' }
    if ("$($J.fileserver)" -notmatch '^http://[A-Za-z0-9][A-Za-z0-9.-]{2,252}:\d{2,5}$') { $e += 'site.json: bad fileserver' }
    if (@($J.groups).Count -eq 0 -or @($J.groups | Where-Object { "$_" -notmatch '^[A-Za-z0-9_-]+(,[A-Za-z0-9_-]+)*$' }).Count) { $e += 'site.json: bad groups' }
    return , $e
}

function Test-ClientAgentName([string]$Name) {
    if ($Name -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{2,40}$') { return 'Use only A-Z a-z 0-9 . _ - (3-41 characters)' }
    if ($Name -notmatch '(?i)(pc|laptop)') { return 'Name must contain pc or laptop' }
    return ''
}

function Read-AgentName([scriptblock]$Ask) {
    for ($i = 0; $i -lt 10; $i++) {
        $n = "$(& $Ask 'Agent name (must contain pc or laptop, e.g. Somchai-pc-dell)')".Trim()
        $x = Test-ClientAgentName $n
        if (-not $x) { return $n }
        Write-Host "  $x" -ForegroundColor Yellow
    }
    throw 'No valid agent name after 10 tries'
}

function Read-GroupChoice([string[]]$Groups, [scriptblock]$Ask) {
    for ($i = 0; $i -lt $Groups.Count; $i++) { Write-Host ('  {0,2}. {1}' -f ($i + 1), ($Groups[$i] -split ',')[0]) }
    for ($t = 0; $t -lt 10; $t++) {
        $a = "$(& $Ask 'Department number')".Trim()
        if ($a -match '^\d{1,3}$' -and [int]$a -ge 1 -and [int]$a -le $Groups.Count) { return $Groups[[int]$a - 1] }
        Write-Host "  Type a number 1-$($Groups.Count)" -ForegroundColor Yellow
    }
    throw 'No valid department after 10 tries'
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

function Get-MissingFiles([string]$Dir) { return @($NeedFiles | Where-Object { -not (Test-Path -LiteralPath (Join-Path $Dir $_)) }) }

function Copy-NeedFiles([string]$Src, [string]$Dst) {
    $miss = @(Get-MissingFiles $Src)
    if ($miss.Count) { throw "Missing files: $($miss -join ', ') - prepare the USB again" }
    [void](New-Item -ItemType Directory -Force -Path $Dst)
    foreach ($f in $NeedFiles) { Copy-Item -LiteralPath (Join-Path $Src $f) -Destination (Join-Path $Dst $f) -Force -ErrorAction Stop }
}

function Test-FileSha([string]$Path, [string]$Sha) {
    return ((Test-Path -LiteralPath $Path) -and (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ieq $Sha)
}

function Test-CaTrusted([string]$CerPath) {
    try {
        $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2($CerPath)
        return (Test-Path -LiteralPath "Cert:\LocalMachine\Root\$($c.Thumbprint)")
    } catch { return $false }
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
# ข้อความบนจอ = อังกฤษล้วน: console ของ Windows ส่วนใหญ่ไม่มี glyph ไทย (ขึ้นเป็นกล่อง ; เครื่องจริง 15 ธ.ค. 69)
function Write-Log([string]$Msg, [string]$Color = 'Gray') {
    $line = '{0} {1}' -f (Get-Date).ToString('HH:mm:ss'), $Msg
    Write-Host $line -ForegroundColor $Color
    if ($script:LogPath) { Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8 }
}
function Save-LogToUsb {
    # เก็บสำเนา log ไว้บน USB (ไม่มีรหัส) ; ถอด USB ไปแล้วก็ไม่เป็นไร ตัวจริงอยู่ใน logs\ ของเครื่อง
    if (-not $script:AgentName) { return }
    try { Copy-Item -LiteralPath $script:LogPath -Destination (Join-Path $OnbDir "$($script:AgentName).onboard.log") -Force -ErrorAction Stop } catch { Write-Log "  could not copy the log (see $($script:LogPath))" }
}
$script:Started = $false; $script:AgentName = ''; $script:Groups = ''; $script:Ip = ''
function Stop-Onboard([string]$Msg) {
    Write-Log "STOPPED: $Msg" Red
    if ($script:Started) {
        Write-Log 'Fix it, then run Onboard-Client.cmd again (no new CLI needed).' Yellow
        Save-LogToUsb
    }
    exit 1
}

$sf = Join-Path $OnbDir 'site.json'
if (-not (Test-Path -LiteralPath $sf)) { Stop-Onboard "Not found: $sf - copy the WHOLE prepared folder (including the onboard folder)" }
try { $J = [IO.File]::ReadAllText($sf, [Text.Encoding]::UTF8) | ConvertFrom-Json } catch { Stop-Onboard "Cannot read $sf : $($_.Exception.Message)" }
$errs = Test-SiteJson $J
if ($errs.Count) { Stop-Onboard ($errs -join ' ; ') }
if (-not $DryRun -and -not (Test-IsAdmin)) { Stop-Onboard 'Right-click Onboard-Client.cmd and choose Run as administrator' }
$stamp = (Get-Date).ToString('yyyyMMdd-HHmm')
if ($DryRun) { $script:LogPath = Join-Path $env:TEMP "onboard-dryrun-$stamp.log" }
else { [void](New-Item -ItemType Directory -Force -Path (Join-Path $Dest 'logs')); $script:LogPath = Join-Path $Dest "logs\onboard-$stamp.log" }
Write-Log "New client setup$(if ($DryRun) { ' [dry-run]' })" Cyan
Write-Log "Do not click inside this window (it pauses). If the title says 'Select', press Esc." DarkGray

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
    if ($svc -and $id -and -not $Force) { Stop-Onboard "This PC is already enrolled (agent ID $id) - nothing to do" }
    $script:hasSvc = [bool]$svc
}
Invoke-Step 'info' {
    $ask = { param($m) Read-Host $m }
    $ad = Get-ClientAdapters
    if ($ad.Count -eq 0) { Stop-Onboard 'No physical network adapter found' }
    Write-Log 'MAC / IP of this PC:' Yellow
    foreach ($a in $ad) {
        Write-Log ('  {0}  {1,-15} {2}{3}{4}' -f $a.mac, $a.ip, $a.description, $(if ($a.status -eq 'Up') { '  <- IN USE, type this MAC on the admin PC' }), $(if ($a.random) { '  ! RANDOM MAC' })) $(if ($a.status -eq 'Up') { 'White' } else { 'DarkGray' })
    }
    if (@($ad | Where-Object { $_.random -and $_.status -eq 'Up' }).Count) { Write-Log 'WARNING: random MAC. Turn off Settings > Network > Wi-Fi > Random hardware addresses, then run again.' Yellow }
    # ลงค้างรอบก่อน: ชื่อ + group ฝังใน ossec.conf แล้ว (ข้าม MSI) -> ใช้ค่าเดิม ไม่ถามซ้ำให้ขัดกัน
    $conf = Join-Path $AgentDir 'ossec.conf'
    $old = if ($script:hasSvc -and (Test-Path -LiteralPath $conf)) { Get-EnrollInfo ([IO.File]::ReadAllText($conf)) } else { $null }
    if ($old) {
        $script:AgentName = $old.name; $script:Groups = $old.groups
        Write-Log "Using the name / group from the unfinished install (to change: uninstall Wazuh Agent first)" Yellow
    } else {
        do {
            $script:AgentName = Read-AgentName $ask
            $script:Groups = Read-GroupChoice @($J.groups) $ask
            $c = Read-Host "Name $($script:AgentName) / group $($script:Groups)  OK? (Enter = yes, N = type again)"
        } while ("$c".Trim() -ieq 'n')
    }
    $s = Read-Host -AsSecureString 'Wazuh registration password (typing is not shown)'
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
    try { $script:pw = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
    if ([string]::IsNullOrWhiteSpace($script:pw)) { Stop-Onboard 'No password entered' }
    Write-Log "agent $($script:AgentName)  group $($script:Groups)" White
    Write-Log 'NOW ON THE ADMIN PC: type this MAC + agent name + department + IP, press button 1, paste the CLI into FortiGate.' Yellow
}
Invoke-Step 'copy' {
    if (-not (Test-FileSha (Join-Path $UsbDir 'Sysmon.zip') $J.sysmon_sha256)) { Stop-Onboard 'Sysmon.zip is missing or not the prepared one - prepare the USB again' }
    if (Test-SamePath $UsbDir $Dest) { $m = @(Get-MissingFiles $Dest); if ($m.Count) { Stop-Onboard "Missing files: $($m -join ', ') - prepare the USB again" }; Write-Log "  already in $Dest"; return }
    try { Copy-NeedFiles $UsbDir $Dest; Copy-Item -LiteralPath (Join-Path $UsbDir 'Sysmon.zip') -Destination $Dest -Force -ErrorAction Stop } catch { Stop-Onboard $_.Exception.Message }
    Write-Log "  copied $($NeedFiles.Count + 1) files -> $Dest"
}
Invoke-Step 'network' {
    $need = @(@($J.manager, 1514), @($J.manager, 1515), @(([Uri]$J.fileserver).Host, ([Uri]$J.fileserver).Port))
    $want = ''; $pass = $false
    for ($try = 1; $try -le 30 -and -not $pass; $try++) {
        $q = if ($want) { "Enter = try $want again, or type another IP, Q = quit" } else { 'After the CLI is pasted, type the reserved IP of this PC (Q = quit)' }
        $a = "$(Read-Host $q)".Trim()
        if ($a -ieq 'q') { Stop-Onboard 'Quit before install (nothing installed)' }
        if ($a) { if (Test-Ipv4 $a) { $want = $a } else { Write-Log '  Not a valid IP' Yellow; continue } }
        if (-not $want) { continue }
        if ((Get-LanIps) -notcontains $want) {
            Write-Log '  Asking DHCP for a new IP (release / renew)...'
            & ipconfig.exe /release | Out-Null
            & ipconfig.exe /renew | Out-Null
            for ($i = 0; $i -lt 10 -and (Get-LanIps) -notcontains $want; $i++) { Start-Sleep -Seconds 2 }
        }
        $ips = @(Get-LanIps)
        if ($ips -notcontains $want) { Write-Log "  This PC got IP '$($ips -join ', ')' not $want -> check that the CLI is pasted and the MAC is the one IN USE" Yellow; continue }
        $bad = @()
        foreach ($n in $need) { $ok = Test-TcpPort $n[0] $n[1]; Write-Log ('  {0}:{1} {2}' -f $n[0], $n[1], $(if ($ok) { 'ok' } else { 'FAILED' })); if (-not $ok) { $bad += "$($n[0]):$($n[1])" } }
        if ($bad.Count) { Write-Log "  IP is right but cannot reach: $($bad -join ', ') -> check that all of the CLI is pasted (group part)" Yellow; continue }
        $pass = $true
    }
    if (-not $pass) { Stop-Onboard 'Network is not ready' }
    $script:Ip = $want
    Write-Log "  IP $want OK - the rest is automatic, please wait" Green
}
Invoke-Step 'ca' {
    # หลัง paste CLI เครื่องนี้ผ่าน deep inspection แล้ว -> ลง CA ก่อนขั้นที่อาจใช้ HTTPS ; ล้ม = ไปต่อ แล้วขั้น verify ขึ้น FAIL (งานฟลีตลงซ้ำให้ทุกวัน)
    try { & (Join-Path $Dest 'Install-FortiGateCA.ps1') -CertPath (Join-Path $Dest 'Fortinet_CA_SSL.cer') *>&1 | ForEach-Object { Write-Log "  ca: $_" } }
    catch { Write-Log "  ca stopped: $($_.Exception.Message)" Red }
}
Invoke-Step 'msi' {
    $script:msi = Join-Path $UsbDir $J.msi_name
    if (-not (Test-Path -LiteralPath $script:msi)) { Stop-Onboard "Not found: $($J.msi_name)" }
    $h = (Get-FileHash -LiteralPath $script:msi -Algorithm SHA256).Hash.ToLower()
    if ($h -ne $J.msi_sha256) { Stop-Onboard "MSI SHA256 mismatch ($($h.Substring(0, 12))...)" }
    $sig = Get-AuthenticodeSignature -LiteralPath $script:msi
    if ($sig.Status -ne 'Valid' -or "$($sig.SignerCertificate.Subject)" -notmatch 'Wazuh') { Stop-Onboard "MSI signature not valid ($($sig.Status))" }
    Write-Log "  MSI ok: $(Split-Path -Leaf $script:msi) signed by Wazuh"
}
Invoke-Step 'msiexec' {
    if ($script:hasSvc) { Write-Log '  WazuhSvc already there, skip MSI'; return }
    $p = Start-Process msiexec.exe -ArgumentList (Get-MsiArgs $script:msi $J.manager $script:AgentName $script:Groups (Join-Path $Dest "logs\onboard-msi-$stamp.log")) -Wait -PassThru
    if ($p.ExitCode -notin 0, 3010) { Stop-Onboard "msiexec exit $($p.ExitCode) - see logs\onboard-msi-$stamp.log" }
    Write-Log "  msiexec exit $($p.ExitCode)"
}
try {
    Invoke-Step 'authd' {
        $conf = Join-Path $AgentDir 'ossec.conf'
        $script:authd = Get-AuthdPassPath $(if (Test-Path -LiteralPath $conf) { [IO.File]::ReadAllText($conf) } else { '' }) $AgentDir
        if (-not $script:authd) { Stop-Onboard 'bad authorization_pass_path in ossec.conf' }
        Write-SecretFile $script:authd $script:pw
        $script:pw = $null
        Write-Log "  temporary $(Split-Path -Leaf $script:authd) written (SYSTEM + Administrators)"
    }
    Invoke-Step 'v1' {
        $ErrorActionPreference = 'Continue'; $global:LASTEXITCODE = 0
        # กันคำสั่งโหลดที่ลืมใส่ -UseBasicParsing: PowerShell รุ่นอัปเดตใหม่อาจหยุดถามยืนยัน
        $global:PSDefaultParameterValues = @{ 'Invoke-WebRequest:UseBasicParsing' = $true }; $global:ProgressPreference = 'SilentlyContinue'
        # v1 บรรทัดแรกตั้ง execution policy: ใต้ process Bypass คำสั่งนี้โยน error และใน try นี้ = v1 หยุดทั้งตัว (เครื่องจริง 15 ธ.ค. 69) -> ตั้งค่าสุดท้ายเองข้างล่าง
        function Set-ExecutionPolicy { }
        try { & (Join-Path $Dest $V1Name) *>&1 | ForEach-Object { Write-Log "  v1: $_" } } catch { Write-Log "  v1 stopped: $($_.Exception.Message)" Red }
        try { Microsoft.PowerShell.Security\Set-ExecutionPolicy Restricted -Scope CurrentUser -Force -ErrorAction Stop } catch { }
        if ($LASTEXITCODE -ne 0) { Write-Log "  v1 exit $LASTEXITCODE (checked again in enroll / verify)" Yellow }
        if ((Get-Service WazuhSvc -ErrorAction SilentlyContinue).Status -ne 'Running') { Start-Service WazuhSvc -ErrorAction SilentlyContinue }
    }
    Invoke-Step 'enroll' {
        $keys = Join-Path $AgentDir 'client.keys'
        for ($i = 0; $i -lt 30 -and -not $script:agentId; $i++) {
            Start-Sleep -Seconds 3
            if (Test-Path -LiteralPath $keys) { $script:agentId = Get-AgentIdFromKeys ([IO.File]::ReadAllText($keys)) }
        }
        if ($script:agentId) { Write-Log "  enrolled, agent ID $($script:agentId)" Green }
        else {
            Write-Log '  no client.keys after 90 seconds - last errors in ossec.log:' Red
            $ol = Join-Path $AgentDir 'ossec.log'
            if (Test-Path -LiteralPath $ol) { Get-Content -LiteralPath $ol -Tail 300 | Where-Object { $_ -match 'ERROR|enroll|authd|Invalid|Duplicate' } | Select-Object -Last 8 | ForEach-Object { Write-Log "    $_" } }
        }
    }
} finally {
    Invoke-Step 'cleanup' {
        $script:pw = $null
        if ($script:authd -and (Test-Path -LiteralPath $script:authd)) { Remove-Item -LiteralPath $script:authd -Force }
        Write-Log "  temporary password file removed: $(-not ($script:authd -and (Test-Path -LiteralPath $script:authd)))"
    }
}
if ($agentId -or $DryRun) {
    Invoke-Step 'fleet-task' {
        Write-Log '  running run-ssjmuk-task.bat (takes several minutes)'
        & cmd.exe /c "`"$(Join-Path $Dest 'run-ssjmuk-task.bat')`""
        Write-Log "  run-ssjmuk-task.bat exit $LASTEXITCODE"
    }
    Invoke-Step 'schedule' {
        if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { Write-Log "  task '$TaskName' already there"; return }
        & (Join-Path $Dest 'setup-task-scheduler.ps1') *>&1 | ForEach-Object { Write-Log "  task: $_" }
    }
}
Invoke-Step 'verify' {
    Add-Check 'enroll' ([bool]$agentId) $(if ($agentId) { "ID $agentId" } else { 'no client.keys' })
    Add-Check 'authd.pass' (-not ($authd -and (Test-Path -LiteralPath $authd))) 'temporary password file is gone'
    # งานฟลีต restart service เอง -> รอให้กลับมาก่อนตัดสิน
    for ($i = 0; $i -lt 20 -and $agentId -and (Get-Service WazuhSvc -ErrorAction SilentlyContinue).Status -ne 'Running'; $i++) { Start-Sleep -Seconds 3 }
    Add-Check 'ca' (Test-CaTrusted (Join-Path $Dest 'Fortinet_CA_SSL.cer')) 'firewall CA in Trusted Root'
    Add-Check 'WazuhSvc' ((Get-Service WazuhSvc -ErrorAction SilentlyContinue).Status -eq 'Running')
    Add-Check 'Sysmon' (@(Get-Service Sysmon64, Sysmon -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' }).Count -gt 0)
    # shared agent.conf มาถึงหลังลงทะเบียนราว 1 นาที -> รอได้ถึง 3 นาทีก่อนตัดสิน
    for ($i = 0; $i -le 36; $i++) {
        $cf = @((Join-Path $AgentDir 'ossec.conf'), (Join-Path $AgentDir 'shared\agent.conf')) | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { [IO.File]::ReadAllText($_) }
        if (-not $agentId -or (Test-SysmonChannel @($cf))) { break }
        if ($i -eq 0) { Write-Log '  waiting for the group settings from the manager (up to 3 minutes)...' }
        Start-Sleep -Seconds 5
    }
    Add-Check 'sysmon-log' (Test-SysmonChannel @($cf)) 'Sysmon channel in ossec.conf / shared agent.conf'
    Add-Check 'task' ([bool](Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue))
    $ok = Test-ResultOk $agentId $checks
    Write-Log '----------------------------------------'
    Write-Log "RESULT: $(if ($ok) { 'SUCCESS' } else { 'FAILED' })   agent $($script:AgentName)   ID $agentId   IP $($script:Ip)" $(if ($ok) { 'Green' } else { 'Red' })
    Write-Log $(if ($ok) { 'Done here. On the admin PC press button 2.' } else { 'See the FAIL lines above. On the admin PC press button 2.' }) Cyan
    Save-LogToUsb
}
if ($DryRun) { Write-Log 'dry-run finished (nothing changed)' Cyan }
