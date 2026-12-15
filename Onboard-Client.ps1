<#
Onboard-Client.ps1 - ติดตั้งเครื่องลูกข่ายใหม่จาก USB (คู่กับโปรแกรมฝั่ง admin)
รัน: คลิกขวา Onboard-Client.cmd บน USB -> Run as administrator
  ยังไม่มี onboard\<ชื่อเครื่อง>.onboard.json บน USB = ขั้น 0: เก็บชื่อเครื่อง + MAC/IP ลง onboard\<ชื่อเครื่อง>.client.json
  มีแล้ว = ขั้นติดตั้ง: copy -> ตรวจเส้นทาง -> MSI -> v1 -> ลงทะเบียน -> task -> onboard\<ชื่อเครื่อง>.result.json
รหัสลงทะเบียนพิมพ์ตอนรัน (ซ่อนตัวอักษร) เขียนลง authd.pass เฉพาะช่วงลงทะเบียนแล้วลบ ไม่ผ่าน argv / log
-DryRun = แสดงลำดับขั้นโดยไม่แตะเครื่อง ; -Force = ติดตั้งทับเครื่องที่ลงทะเบียนแล้ว ; -LibOnly = โหลดฟังก์ชันอย่างเดียว (test)
#>
param([switch]$Force, [switch]$DryRun, [switch]$LibOnly, [string]$UsbDir = $PSScriptRoot)

$Dest = Join-Path $env:SystemDrive 'install-sysmon'
$AgentDir = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
$TaskName = 'SSJMUK Cyber Update'
$V1Name = 'v1_AgentInstallScript-sysmon-wazuh-activeresponse.ps1'
# ไม่ copy ของ admin / หลักฐาน / log ลงเครื่องผู้ใช้ (USB ควรมาจากปุ่ม "เตรียม USB" ที่ export เฉพาะไฟล์ใน git อยู่แล้ว - ชั้นนี้กันพลาด)
$CopyExcludeDirs = @('.git', 'onboard', 'logs', 'dfir-found', 'dfir-tmp', '_incident-oneoff', '_bck_files', 'var-ossec-etc',
    'requirement-update-script', 'wazuh-export-log', 'diagram-project')
$CopyExcludeFiles = @('README2.md', 'tmp-command.md', 'CLAUDE.md', '*.SECRET', '*.msi', '*_bck*', '*.bak*', 'last_jitter.txt')
$Steps = @('guard', 'copy', 'preflight', 'password', 'msi', 'msiexec', 'authd', 'v1', 'enroll', 'cleanup', 'fleet-task', 'schedule', 'verify')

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

function New-ClientInfo([string]$Hostname, $Adapters) {
    return [ordered]@{ schema = 1; hostname = $Hostname; adapters = @($Adapters); created = (Get-Date).ToString('yyyy-MM-dd HH:mm') }
}

function Test-OnboardJson($J, [string]$Hostname) {
    $e = @()
    if ($J.schema -ne 1) { $e += 'schema ไม่ใช่ 1' }
    if ("$($J.hostname)" -ne $Hostname) { $e += "ไฟล์นี้ของเครื่อง '$($J.hostname)' ไม่ใช่เครื่องนี้ '$Hostname'" }
    if ("$($J.agent_name)" -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{2,40}$') { $e += 'agent_name รูปแบบผิด' }
    if ("$($J.groups)" -notmatch '^[A-Za-z0-9_-]+(,[A-Za-z0-9_-]+)*$') { $e += 'groups รูปแบบผิด' }
    if ("$($J.manager)" -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{2,252}$') { $e += 'manager รูปแบบผิด' }
    if ("$($J.version)" -notmatch '^\d+\.\d+\.\d+$') { $e += 'version รูปแบบผิด' }
    if ("$($J.msi_name)" -and "$($J.msi_name)" -notmatch '^wazuh-agent-[0-9.]+-\d+\.msi$') { $e += 'msi_name รูปแบบผิด' }
    if ("$($J.msi_sha256)" -and "$($J.msi_sha256)" -notmatch '^[0-9a-f]{64}$') { $e += 'msi_sha256 รูปแบบผิด' }
    if ("$($J.msi_name)" -and -not "$($J.msi_sha256)") { $e += 'มี msi_name แต่ไม่มี msi_sha256' }
    return , $e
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

function Get-MsiArgs([string]$Msi, $J, [string]$LogPath) {
    # ไม่มีรหัสใน argv (Sysmon EID 1 / 4688 เก็บ CommandLine เข้า Wazuh) - agent อ่านจาก authd.pass ตอนลงทะเบียน
    return @('/i', "`"$Msi`"", '/q', "WAZUH_MANAGER=`"$($J.manager)`"", "WAZUH_AGENT_NAME=`"$($J.agent_name)`"",
        "WAZUH_AGENT_GROUP=`"$($J.groups)`"", '/l*v', "`"$LogPath`"")
}

function Get-RobocopyArgs([string]$Src, [string]$Dst) {
    # เรียกผ่าน & (PowerShell ใส่ quote ให้ path ที่มีเว้นวรรคเอง) ; ตัด \ ท้าย กัน "E:\" กลืน quote ปิด
    return @($Src.TrimEnd('\'), $Dst.TrimEnd('\'), '/E', '/XO', '/R:1', '/W:1', '/NP', '/NFL', '/NDL', '/XD') +
    @($CopyExcludeDirs) + @('/XF') + @($CopyExcludeFiles)
}

function Get-OnboardMode([string]$Usb, [string]$Hostname, [string]$DestDir) {
    if ([IO.Path]::GetFullPath($Usb).TrimEnd('\') -ieq [IO.Path]::GetFullPath($DestDir).TrimEnd('\')) { return 'wrong-location' }
    if (Test-Path -LiteralPath (Join-Path $Usb "onboard\$Hostname.onboard.json")) { return 'install' }
    return 'collect'
}

function New-ResultRecord([string]$Hostname, [string]$AgentName, [string]$AgentId, $Checks) {
    $bad = @($Checks | Where-Object { $_.status -ne 'ok' })
    return [ordered]@{ schema = 1; hostname = $Hostname; agent_name = $AgentName; agent_id = $AgentId; ok = ($AgentId -ne '' -and $bad.Count -eq 0)
        checks = @($Checks); finished = (Get-Date).ToString('yyyy-MM-dd HH:mm')
    }
}

function New-FailResult([string]$Hostname, [string]$AgentName, [string]$Step, [string]$Msg) {
    # หยุดกลางขั้นติดตั้ง -> admin ยังได้ result.json (ok false) ไปทางปิด policy ชั่วคราว ไม่ต้องเดา
    return New-ResultRecord $Hostname $AgentName '' @([pscustomobject]@{ name = "step-$Step"; status = 'fail'; detail = $Msg })
}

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

function Write-JsonFile([string]$Path, $Obj) { [IO.File]::WriteAllText($Path, ($Obj | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false))) }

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
$HostName = $env:COMPUTERNAME
$OnbDir = Join-Path $UsbDir 'onboard'
$script:LogPath = $null
function Write-Log([string]$Msg, [string]$Color = 'Gray') {
    $line = '{0} {1}' -f (Get-Date).ToString('HH:mm:ss'), $Msg
    Write-Host $line -ForegroundColor $Color
    if ($script:LogPath) { Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8 }
}
$script:Started = $false; $script:CurStep = ''
function Stop-Onboard([string]$Msg) {
    Write-Log "หยุด: $Msg" Red
    if ($script:Started) {
        try {
            Write-JsonFile (Join-Path $OnbDir "$HostName.result.json") (New-FailResult $HostName "$($J.agent_name)" $script:CurStep $Msg)
            Copy-Item -LiteralPath $script:LogPath -Destination (Join-Path $OnbDir "$HostName.onboard.log") -Force
            Write-Log "เขียน result.json (ไม่สำเร็จ) ลง USB แล้ว -> ที่เครื่อง admin กดปุ่ม 5 โหลดผลติดตั้ง" Yellow
        } catch { Write-Log "เขียน result.json ไม่ได้: $($_.Exception.Message)" Red }
    }
    exit 1
}

$mode = Get-OnboardMode $UsbDir $HostName $Dest
if ($mode -eq 'wrong-location') { Stop-Onboard "รันจาก $Dest ไม่ได้ - รัน Onboard-Client.cmd จาก USB" }

if ($mode -eq 'collect') {
    Write-Log "ขั้น 0: เก็บข้อมูลเครื่อง $HostName" Cyan
    $ad = Get-ClientAdapters
    if ($ad.Count -eq 0) { Stop-Onboard 'ไม่พบการ์ดแลนแบบ physical' }
    foreach ($a in $ad) {
        Write-Log ('  {0,-26} {1,-18} {2,-16} {3}{4}' -f $a.name, $a.mac, $a.ip, $a.status, $(if ($a.random) { '  <- MAC สุ่ม' }))
    }
    if (@($ad | Where-Object { $_.random }).Count) { Write-Log 'เตือน: มี MAC แบบสุ่ม -> Settings > Network > Wi-Fi > Random hardware addresses = Off ก่อนจอง IP' Yellow }
    [void](New-Item -ItemType Directory -Force -Path $OnbDir)
    $f = Join-Path $OnbDir "$HostName.client.json"
    Write-JsonFile $f (New-ClientInfo $HostName $ad)
    Write-Log "บันทึก $f" Green
    Write-Log 'ถัดไป: เสียบ USB ที่เครื่อง admin -> Onboard-Admin โหลด client.json -> paste CLI ชุด 1 -> บันทึกลง USB -> กลับมารันไฟล์นี้อีกครั้ง' Cyan
    exit 0
}

# ---- ขั้นติดตั้ง ----
$jf = Join-Path $OnbDir "$HostName.onboard.json"
try { $J = [IO.File]::ReadAllText($jf, [Text.Encoding]::UTF8) | ConvertFrom-Json } catch { Stop-Onboard "อ่าน $jf ไม่ได้: $($_.Exception.Message)" }
$errs = Test-OnboardJson $J $HostName
if ($errs.Count) { Stop-Onboard ($errs -join ' ; ') }
if (-not $DryRun -and -not (Test-IsAdmin)) { Stop-Onboard 'ขั้นติดตั้งต้อง Run as administrator (คลิกขวา Onboard-Client.cmd)' }
$stamp = (Get-Date).ToString('yyyyMMdd-HHmm')
if ($DryRun) { $script:LogPath = Join-Path $env:TEMP "onboard-dryrun-$stamp.log" }
else { [void](New-Item -ItemType Directory -Force -Path (Join-Path $Dest 'logs')); $script:LogPath = Join-Path $Dest "logs\onboard-$stamp.log" }
Write-Log "ขั้นติดตั้ง: $HostName -> agent $($J.agent_name) group $($J.groups)$(if ($DryRun) { ' [dry-run ไม่แตะเครื่อง]' })" Cyan

$checks = @(); $agentId = ''; $authd = $null; $pw = $null
function Invoke-Step([string]$Name, [scriptblock]$Do) {
    Write-Log "STEP $([array]::IndexOf($Steps, $Name) + 1) $Name" Cyan
    if ($DryRun) { return }
    $script:Started = $true; $script:CurStep = $Name
    & $Do
}
function Add-Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    $script:checks += [pscustomobject]@{ name = $Name; status = $(if ($Ok) { 'ok' } else { 'fail' }); detail = $Detail }
    Write-Log ('  {0,-12} {1} {2}' -f $Name, $(if ($Ok) { 'ok' } else { 'FAIL' }), $Detail) $(if ($Ok) { 'Green' } else { 'Red' })
}

# guard ก่อน copy: เครื่องที่มี agent แล้วต้องไม่ถูกเขียนทับไฟล์ใด ๆ
Invoke-Step 'guard' {
    $svc = Get-Service WazuhSvc -ErrorAction SilentlyContinue
    $keys = Join-Path $AgentDir 'client.keys'
    $id = if (Test-Path -LiteralPath $keys) { Get-AgentIdFromKeys ([IO.File]::ReadAllText($keys)) } else { '' }
    if ($svc -and $id -and -not $Force) { Stop-Onboard "เครื่องนี้ลงทะเบียนแล้ว (agent ID $id) - ถ้าตั้งใจลงใหม่ รันด้วย -Force" }
    $script:hasSvc = [bool]$svc
}
Invoke-Step 'copy' {
    $out = & robocopy.exe @(Get-RobocopyArgs $UsbDir $Dest)
    if ($LASTEXITCODE -ge 8) { $out | Select-Object -Last 15 | ForEach-Object { Write-Log "  $_" }; Stop-Onboard "robocopy ล้ม (exit $LASTEXITCODE)" }
    Write-Log "  copy USB -> $Dest เสร็จ (robocopy exit $LASTEXITCODE)"
}
Invoke-Step 'preflight' {
    $need = @(@($J.manager, 1514), @($J.manager, 1515), @('raw.githubusercontent.com', 443), @('download.sysinternals.com', 443))
    if (-not $J.msi_name) { $need += , @('packages.wazuh.com', 443) }
    $bad = @()
    foreach ($n in $need) { $ok = Test-TcpPort $n[0] $n[1]; Write-Log ('  {0}:{1} {2}' -f $n[0], $n[1], $(if ($ok) { 'ok' } else { 'ไม่ผ่าน' })); if (-not $ok) { $bad += "$($n[0]):$($n[1])" } }
    if ($bad.Count) { Stop-Onboard "ต่อไม่ได้: $($bad -join ', ') -> ที่เครื่อง admin ยังไม่ paste CLI ชุด 1 / IP เครื่องนี้ไม่ตรงที่จอง (ipconfig /release + /renew)" }
}
Invoke-Step 'password' {
    $s = Read-Host -AsSecureString 'รหัสลงทะเบียน Wazuh (ตัวอักษรไม่แสดง)'
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
    try { $script:pw = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
    if ([string]::IsNullOrWhiteSpace($script:pw)) { Stop-Onboard 'ไม่ได้ใส่รหัส' }
}
Invoke-Step 'msi' {
    if ($J.msi_name) {
        $script:msi = Join-Path $UsbDir $J.msi_name
        if (-not (Test-Path -LiteralPath $script:msi)) { Stop-Onboard "ไม่พบ $($J.msi_name) บน USB" }
        $h = (Get-FileHash -LiteralPath $script:msi -Algorithm SHA256).Hash.ToLower()
        if ($h -ne $J.msi_sha256) { Stop-Onboard "SHA256 ของ MSI ไม่ตรงที่ admin บันทึก ($($h.Substring(0, 12))...)" }
    } else {
        $script:msi = Join-Path $env:TEMP "wazuh-agent-$($J.version)-1.msi"
        Invoke-WebRequest -UseBasicParsing -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$($J.version)-1.msi" -OutFile $script:msi -ErrorAction Stop
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $script:msi
    if ($sig.Status -ne 'Valid' -or "$($sig.SignerCertificate.Subject)" -notmatch 'Wazuh') { Stop-Onboard "ลายเซ็น MSI ไม่ผ่าน ($($sig.Status))" }
    Write-Log "  MSI ok: $(Split-Path -Leaf $script:msi) ลายเซ็น Wazuh"
}
Invoke-Step 'msiexec' {
    if ($script:hasSvc) { Write-Log '  มี WazuhSvc อยู่แล้ว ข้ามการติดตั้ง MSI'; return }
    $p = Start-Process msiexec.exe -ArgumentList (Get-MsiArgs $script:msi $J (Join-Path $Dest "logs\onboard-msi-$stamp.log")) -Wait -PassThru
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
    $res = New-ResultRecord $HostName $J.agent_name $agentId $checks
    Write-JsonFile (Join-Path $OnbDir "$HostName.result.json") $res
    Copy-Item -LiteralPath $script:LogPath -Destination (Join-Path $OnbDir "$HostName.onboard.log") -Force
    Write-Log "ผล: $(if ($res.ok) { 'สำเร็จ' } else { 'ไม่สำเร็จ' }) -> เสียบ USB ที่เครื่อง admin กดปุ่ม 5 โหลดผลติดตั้ง" $(if ($res.ok) { 'Green' } else { 'Red' })
}
if ($DryRun) { Write-Log 'dry-run จบ (ไม่ได้แตะเครื่อง)' Cyan }
