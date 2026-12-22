# PrinterMonitor agent ของน้องฝึกงาน บนเครื่องกลางแชร์เครื่องพิมพ์ (22 ธ.ค. 69 ; CSOC client-onboard/printmon/README.md)
# ทำแทน install_central_agent.bat (bat มี pause / set /p = ค้างในงานฟลีต) ; โค้ด agent ไม่แก้ ใช้ไฟล์ของน้องทั้งไฟล์
# ไฟล์มาทาง Wazuh shared group PrintCenter (ช่องเข้ารหัสของ agent ; repo นี้ public ห้ามมี token / IP / โค้ดของน้อง) :
#   printmon-agent.SECRET = agent_config.json (มี token) ; printmon-central_agent.ps1 = central_agent.ps1
# Daily : ทุกรอบเทียบ hash ไฟล์ / ACL / task แล้วซ่อมเอง ; ผล 1 บรรทัดขึ้นการ์ด act[pm1 ...]
# ต่างจาก bat :
#   ล็อก ACL โฟลเดอร์ให้ SYSTEM + Administrators (bat สืบสิทธิ์ ProgramData = ผู้ใช้อ่าน token + วางไฟล์ในโฟลเดอร์ที่ SYSTEM รันได้)
#   restart spooler เฉพาะตอนคิวว่าง (bat restart ทันที = งานพิมพ์ที่ค้างคิวหาย) ; คิวไม่ว่าง = รอรอบถัดไป
#   ไม่รัน -Once (ไม่สร้าง powershell ลูกซ้อน) : ต่อ TCP ไป server + นับบรรทัด WARN/ERROR ใน agent.log แทน
# exit 0 = task Running + ACL ถูก ; 2 = ยังไม่ครบ / config ผิด (ดูผล) ; 3 = ยังไม่มีไฟล์จาก manager (ยังไม่อยู่กลุ่ม / ยังไม่ sync)
# ย้อนกลับ : actions/20261222-printmon-remove.ps1 (หรือ uninstall_central_agent.bat ของน้อง)
param(
    [string]$ResultPath, [string]$BackupDir,
    [string]$SharedDir = "${env:ProgramFiles(x86)}\ossec-agent\shared",
    [string]$InstallDir = (Join-Path $env:ProgramData 'PrinterMonitorAgent')
)
$ErrorActionPreference = 'Stop'
$task = 'PrinterMonitorCentralAgent'
$fwName = 'Allow Printer Monitor Agent Outbound (80,443)'
$stateKey = 'HKLM:\SOFTWARE\SSJMUK\PrintMon'
$titleKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers'
$okSid = @('S-1-5-18', 'S-1-5-32-544')
# central_agent.ps1 ที่ยอมให้ SYSTEM รัน : pin เหมือนไฟล์อื่นของฟลีต (manager ถูกเจาะ ต้องไม่เท่ากับได้ SYSTEM ทุกเครื่องกลาง)
# รุ่นใหม่ของน้อง = เพิ่ม hash 1 บรรทัด (เก็บรุ่นเก่าไว้จนทุกเครื่องเปลี่ยน) ; ไม่ตรง = ไม่ copy ตัวเดิมรันต่อ ผล unpinned
$Pins = @(
    '7A5833477891DA285B08FDBCE2753AC90562B522955EBFAA9C13AD5B4A938C74'   # 21 ธ.ค. 69 (ไฟล์ที่น้องส่ง 22 ธ.ค.)
)

function Write-Result([string]$Text, [int]$Code) {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $Text
    exit $Code
}
function Get-Sha([string]$Path) {
    if (Test-Path -LiteralPath $Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash } else { '' }
}
function Get-Sid($Ident) {
    try { $Ident.Translate([Security.Principal.SecurityIdentifier]).Value } catch { "$Ident" }
}
# ไฟล์ที่ผู้อื่นเป็นเจ้าของ / มีสิทธิ์ Allow ให้คนอื่น = ถูกวางไว้ก่อน -> นับว่าไม่ถูก
function Test-Owned([string]$Path) {
    $a = Get-Acl -LiteralPath $Path
    if ($okSid -notcontains (Get-Sid (New-Object Security.Principal.NTAccount $a.Owner))) { return $false }
    @($a.Access | Where-Object { "$($_.AccessControlType)" -eq 'Allow' -and $okSid -notcontains (Get-Sid $_.IdentityReference) }).Count -eq 0
}
# owner ต้องเปลี่ยนด้วย : ติดตั้งมือด้วยบัญชีผู้ใช้ = ผู้ใช้เป็นเจ้าของ (แก้ DACL คืนเองได้) ; SYSTEM อยู่ในกลุ่ม Administrators จึงตั้งได้
function Set-LockedAcl([string]$Dir) {
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inh = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($s in $okSid) {
        $id = New-Object Security.Principal.SecurityIdentifier $s
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id, 'FullControl', $inh, 'None', 'Allow')))
    }
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
    (Get-Item -LiteralPath $Dir -Force).SetAccessControl($acl)
}
function Copy-IfChanged([string]$Src, [string]$Dst) {
    if ((Get-Sha $Src) -eq (Get-Sha $Dst)) { return $false }
    Copy-Item -LiteralPath $Src -Destination "$Dst.tmp" -Force
    Move-Item -LiteralPath "$Dst.tmp" -Destination $Dst -Force
    $true
}

$srcCfg = Join-Path $SharedDir 'printmon-agent.SECRET'
$srcPs1 = Join-Path $SharedDir 'printmon-central_agent.ps1'
if (-not (Test-Path -LiteralPath $srcCfg) -or -not (Test-Path -LiteralPath $srcPs1)) { Write-Result 'noconf' 3 }
$step = 'conf'
try {
    $cfg = [IO.File]::ReadAllText($srcCfg) | ConvertFrom-Json
    $uri = [Uri]"$($cfg.server_url)"
    if ($uri.Scheme -notin 'http', 'https' -or -not "$($cfg.agent_token)" -or "$($cfg.agent_token)" -eq 'REPLACE_WITH_TOKEN') { throw 'bad' }
} catch { Write-Result 'badconf' 2 }
$srcSha = Get-Sha $srcPs1
if ($Pins -notcontains $srcSha) { Write-Result "unpinned ver=$($srcSha.Substring(0, 8))" 2 }

try {
    $chg = New-Object System.Collections.Generic.List[string]
    $step = 'dir'
    if (Test-Path -LiteralPath $InstallDir) {
        if ((Get-Item -LiteralPath $InstallDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { Write-Result 'reparse-dir' 2 }
    } else { New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null }
    $step = 'acl'
    if (-not (Test-Owned $InstallDir) -or (Get-Acl -LiteralPath $InstallDir).AreAccessRulesProtected -eq $false) { Set-LockedAcl $InstallDir; $chg.Add('acl') }
    # ของที่ไม่ใช่ไฟล์ของเรา (link / โฟลเดอร์ / ไฟล์ที่คนอื่นเป็นเจ้าของ) ลบทิ้ง : log / state สร้างใหม่ได้ ; link ลบแค่ตัว link
    $removed = 0
    foreach ($c in @(Get-ChildItem -LiteralPath $InstallDir -Force)) {
        if ($c.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            if ($c.PSIsContainer) { [IO.Directory]::Delete($c.FullName) } else { [IO.File]::Delete($c.FullName) }
            $removed++
        } elseif ($c.PSIsContainer) {
            [IO.Directory]::Delete($c.FullName, $true); $removed++   # .NET ไม่ตามเข้า junction ข้างใน (Remove-Item -Recurse ของ 5.1 ตาม)
        } elseif (-not (Test-Owned $c.FullName)) {
            Remove-Item -LiteralPath $c.FullName -Force; $removed++
        }
    }
    if ($removed) { $chg.Add("rm$removed") }

    $step = 'copy'
    $ps1 = Join-Path $InstallDir 'central_agent.ps1'
    if (Copy-IfChanged $srcPs1 $ps1) { $chg.Add('ps1') }
    if (Copy-IfChanged $srcCfg (Join-Path $InstallDir 'agent_config.json')) { $chg.Add('cfg') }

    $step = 'evtlog'
    $lc = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration 'Microsoft-Windows-PrintService/Operational'
    if (-not $lc.IsEnabled -or $lc.MaximumSizeInBytes -lt 16MB) {
        $lc.IsEnabled = $true
        if ($lc.MaximumSizeInBytes -lt 16MB) { $lc.MaximumSizeInBytes = 16MB }
        $lc.SaveChanges(); $chg.Add('evtlog')
    }

    # ชื่อเอกสารใน event 307 (user อนุมัติ 22 ธ.ค. 69) : spooler อ่านค่าตอน start -> ต้อง restart ครั้งเดียว
    $step = 'title'
    if ((Get-ItemProperty -LiteralPath $titleKey -Name ShowJobTitleInEventLogs -ErrorAction SilentlyContinue).ShowJobTitleInEventLogs -ne 1) {
        if (-not (Test-Path -LiteralPath $titleKey)) { New-Item -Path $titleKey -Force | Out-Null }
        Set-ItemProperty -LiteralPath $titleKey -Name ShowJobTitleInEventLogs -Value 1 -Type DWord
        if (-not (Test-Path -LiteralPath $stateKey)) { New-Item -Path $stateKey -Force | Out-Null }
        Set-ItemProperty -LiteralPath $stateKey -Name TitleSetUtc -Value ([string](Get-Date).ToUniversalTime().Ticks)
    }
    $title = 'on'
    $setAt = (Get-ItemProperty -LiteralPath $stateKey -Name TitleSetUtc -ErrorAction SilentlyContinue).TitleSetUtc
    if ($setAt) {
        $sp = Get-Process spoolsv -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($sp -and $sp.StartTime.ToUniversalTime().Ticks -gt [int64]$setAt) {
            Remove-ItemProperty -LiteralPath $stateKey -Name TitleSetUtc
        } else {
            $jobs = @(Get-CimInstance Win32_PrintJob -ErrorAction SilentlyContinue).Count
            if ($jobs -gt 0) { $title = "wait-jobs$jobs" } else {
                try { Restart-Service -Name Spooler -Force; Remove-ItemProperty -LiteralPath $stateKey -Name TitleSetUtc; $title = 'restarted' }
                catch { $title = 'restart-fail' }
            }
        }
    }

    $step = 'fw'
    if ($uri.Host -match '^\d{1,3}(\.\d{1,3}){3}$' -and -not (Get-NetFirewallRule -DisplayName $fwName -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $fwName -Direction Outbound -Action Allow -Protocol TCP -RemotePort 80, 443 -RemoteAddress $uri.Host -Profile Any | Out-Null
        $chg.Add('fw')
    }

    # task เหมือน bat ทุกค่า (ชื่อ / SYSTEM / AtStartup / restart 3 ครั้ง) -> uninstall ของน้องใช้ได้
    $step = 'task'
    $arg = '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}"' -f $ps1
    $t = Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    if (-not $t -or "$($t.Principal.UserId)" -notmatch 'SYSTEM' -or "$(@($t.Actions)[0].Arguments)" -ne $arg) {
        $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
        $trg = New-ScheduledTaskTrigger -AtStartup
        $prn = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
        $t = Register-ScheduledTask -TaskName $task -Action $act -Trigger $trg -Principal $prn -Settings $set -Force
        $chg.Add('task')
    }
    if ($chg.Count -or "$($t.State)" -ne 'Running') {
        Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
        Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
            Where-Object { "$($_.CommandLine)" -like '*PrinterMonitorAgent\central_agent.ps1*' } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        Start-ScheduledTask -TaskName $task
        Start-Sleep -Seconds 5
    }
    $state = "$((Get-ScheduledTask -TaskName $task).State)"

    $step = 'health'
    $net = 'fail'
    try {
        $tc = New-Object Net.Sockets.TcpClient
        $ar = $tc.BeginConnect($uri.Host, $uri.Port, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne(3000) -and $tc.Connected) { $net = 'ok' }
        $tc.Close()
    } catch { }
    # agent เขียนวันที่ตาม culture ของเครื่อง (ไทย = ปี พ.ศ.) -> สร้างวันที่ด้วย culture เดียวกันแล้วเทียบเป็นข้อความ
    $days = @((Get-Date).ToString('yyyy-MM-dd'), (Get-Date).AddDays(-1).ToString('yyyy-MM-dd'))
    $err = 0
    $log = Join-Path $InstallDir 'agent.log'
    if (Test-Path -LiteralPath $log) {
        foreach ($l in @(Get-Content -LiteralPath $log -Tail 3000 -Encoding UTF8)) {
            if ($l.Length -gt 11 -and $days -contains $l.Substring(1, 10) -and $l -match '^\[[^\]]+\] \[(WARN|ERROR)\]') { $err++ }
        }
    }
    $shared = @(Get-CimInstance Win32_Printer -ErrorAction SilentlyContinue | Where-Object { $_.Shared }).Count
    $aclOk = if (Test-Owned $InstallDir) { 'ok' } else { 'bad' }
    $c = if ($chg.Count) { $chg -join '+' } else { '-' }
    $txt = "task=$state net=$net err2d=$err title=$title shared=$shared ver=$((Get-Sha $ps1).Substring(0, 8)) acl=$aclOk chg=$c"
    if ($state -eq 'Running' -and $aclOk -eq 'ok') { Write-Result $txt 0 }
    Write-Result $txt 2
} catch {
    Write-Result "error $step line $($_.InvocationInfo.ScriptLineNumber)" 1
}
