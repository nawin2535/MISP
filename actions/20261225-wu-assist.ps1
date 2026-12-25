<#
Windows Update เดินไม่ได้: อ่านเหตุ 1 บรรทัด + คืนค่า Delivery Optimization (DoSvc) เฉพาะ $FixAgents ; ไม่ restart เครื่อง ไม่สั่งโหลดเอง
คำแรก: diag = เครื่องอ่านอย่างเดียว / fix undo dry = เครื่องใน $FixAgents ; ผล ASCII <= $MaxLen ตัว เรียงสำคัญก่อน (ตัดแล้วบอก +n) ไม่มีชื่อผู้ใช้ / ชื่อเครื่อง / path : ดึงออกเฉพาะรหัสกับตัวเลขที่ผ่าน regex
  ds DoSvc A อัตโนมัติ M เอง D ปิด L อ่าน key ไม่ได้ - ไม่มี (D>A แก้แล้ว , u = ปลดล็อก ACL , !n = sc.exe ล้มรหัส n) ; nt เปิดแจ้งเตือนรอ restart ของ Windows
  rb รอ restart (W Windows Update , C ชุดติดตั้งระบบ , 0 ไม่มี) ; up วันนับจาก restart จริง ; sk นาฬิกาเครื่องต่างจากจริงกี่ชั่วโมง (? = วัดไม่ได้)
  F ขึ้นรุ่น / C อัปเดตรายเดือน = รหัสล้มล่าสุด x จำนวน @วันที่ หรือ ok@วันที่ (- = ไม่มีใน 300 รายการล่าสุด) ; sd ผล SetupDiag ; pe รหัสใน setuperr.log
  red เหตุที่ Windows บอกว่าขึ้นรุ่นไม่ได้ ; fr พื้นที่ว่าง GB (เฉพาะ < 30) ; pol มี policy คุมรุ่น / WSUS ; err ส่วนที่อ่านไม่ได้
#>
param([string]$ResultPath, [string]$BackupDir, [string]$Agent,
    [string]$SvcRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services', [string]$ScExe = "$env:windir\System32\sc.exe",
    [string]$Sw = 'HKLM:\SOFTWARE', [string]$SdKey = 'HKLM:\SYSTEM\Setup\SetupDiag\Results', [string]$Root = "$env:SystemDrive\",
    [string]$DateUrl = 'http://www.msftconnecttest.com/connecttest.txt', [double]$ClockAdd = 0, [scriptblock]$History)
$ErrorActionPreference = 'Stop'
# '' = อ่านอย่างเดียว ; 'fix' = แก้เฉพาะ $FixAgents ; 'undo' = คืนค่าเดิมจาก BackupDir
$Mode = 'fix'
$FixAgents = '086', '087'
$MaxLen = 130
$Inv = [Globalization.CultureInfo]::InvariantCulture
$BckSvc = Join-Path $BackupDir 'wu-dosvc.txt'; $BckAcl = Join-Path $BackupDir 'wu-dosvc.sddl'; $BckNt = Join-Path $BackupDir 'wu-notify.txt'
$Items = New-Object System.Collections.Generic.List[string]
$Errs = New-Object System.Collections.Generic.List[string]

function Get-AgentId {
    if ($Agent) { return $Agent }
    foreach ($d in ${env:ProgramFiles(x86)}, $env:ProgramFiles) {
        $f = "$d\ossec-agent\client.keys"
        if (Test-Path -LiteralPath $f) { return ("$(Get-Content -LiteralPath $f -TotalCount 1)" -split ' ')[0] }
    }
}
function Get-Val([string]$Key, [string]$Name) {
    $p = Get-ItemProperty -LiteralPath $Key -ErrorAction SilentlyContinue
    if ($p -and $p.PSObject.Properties[$Name]) { $p.$Name }
}
function Save-Result([string]$Extra = '') {
    $s = if ($id -notin $FixAgents) { 'diag' } elseif ($Mode) { $Mode } else { 'dry' }
    $all = @($Items) + @($Extra | Where-Object { $_ }); $n = 0
    foreach ($i in $all) { if (($s.Length + $i.Length + 1) -gt ($MaxLen - 4)) { continue }; $s += " $i"; $n++ }
    if ($n -lt $all.Count) { $s += " +$($all.Count - $n)" }
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $s
}

# ---- ACL ของ key service : แนวเดียวกับ Unlock-SvcKey ใน client-hygiene.ps1
function Open-Acl([string]$Key, [bool]$Write) {
    $hive, $sub = $Key -split ':\\', 2
    $base = if ($hive -eq 'HKLM') { [Microsoft.Win32.Registry]::LocalMachine } else { [Microsoft.Win32.Registry]::CurrentUser }
    if ($Write) { $base.OpenSubKey($sub, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Security.AccessControl.RegistryRights]'ChangePermissions, ReadPermissions') }
    else { $base.OpenSubKey($sub, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadSubTree, [Security.AccessControl.RegistryRights]'ReadPermissions') }
}
function Open-Key([string]$Key) {
    $hive, $sub = $Key -split ':\\', 2
    $(if ($hive -eq 'HKLM') { [Microsoft.Win32.Registry]::LocalMachine } else { [Microsoft.Win32.Registry]::CurrentUser }).OpenSubKey($sub)
}
function Get-Dacl([string]$Key) {
    $k = Open-Acl $Key $false
    try { $k.GetAccessControl().GetSecurityDescriptorSddlForm('Access') } finally { $k.Close() }
}
function Set-Dacl([string]$Key, [string]$Sddl) {
    $rs = New-Object Security.AccessControl.RegistrySecurity
    $rs.SetSecurityDescriptorSddlForm($Sddl, 'Access')
    $k = Open-Acl $Key $true
    try { $k.SetAccessControl($rs) } finally { $k.Close() }
}
function Get-Ds {
    # เปิด key ไม่ได้ (ACL ล็อกการอ่านด้วย) ต้องไม่ถูกนับเป็น "ไม่มี service"
    try { $k = Open-Key "$SvcRoot\DoSvc" } catch { return 'L' }
    if (-not $k) { return '-' }
    try { $v = $k.GetValue('Start') } finally { $k.Close() }
    if ($null -eq $v) { return '-' }
    switch ([int]$v) { 2 { 'A' } 3 { 'M' } 4 { 'D' } default { "$v" } }
}
function Set-Ds([string]$Type) { $null = & $ScExe config DoSvc start= $Type; $LASTEXITCODE }

function Repair-DoSvc {
    $key = "$SvcRoot\DoSvc"
    if (-not (Test-Path -LiteralPath $BckSvc)) { Set-Content -LiteralPath $BckSvc -Encoding ascii -Value 'D' }
    $u = ''
    $rc = Set-Ds 'delayed-auto'
    if ((Get-Ds) -in 'D', 'L') {
        # เครื่องมือปิดอัปเดตมักใส่ Deny ให้ SYSTEM ที่ key -> SCM เขียนไม่ได้ ; ปลดเฉพาะตอนที่ลองปกติแล้วไม่ผ่าน
        try {
            $old = Get-Dacl $key
            if (-not (Test-Path -LiteralPath $BckAcl)) { Set-Content -LiteralPath $BckAcl -Encoding ascii -Value $old }
            Set-Dacl $key 'D:AI'
        } catch { return "ds=D!$rc-acl" }
        $rc = Set-Ds 'delayed-auto'; $u = 'u'
        if ((Get-Ds) -in 'D', 'L') { Set-Dacl $key $old; return "ds=D!$rc" }
    }
    $null = & $ScExe start DoSvc
    # 1056 = ทำงานอยู่แล้ว ; อย่างอื่นรายงานรหัส (ค่าเริ่มถูกแล้ว Windows เปิดเองรอบบูตหน้า)
    "ds=D>$(Get-Ds)$u" + $(if ($LASTEXITCODE -notin 0, 1056) { "!$LASTEXITCODE" })
}
function Undo-DoSvc {
    if (-not (Test-Path -LiteralPath $BckSvc)) { return 'ds=nosave' }
    $rc = Set-Ds 'disabled'
    $null = & $ScExe stop DoSvc
    if (Test-Path -LiteralPath $BckAcl) { Set-Dacl "$SvcRoot\DoSvc" "$(Get-Content -LiteralPath $BckAcl -TotalCount 1)" }
    if ((Get-Ds) -eq 'D') { 'ds=back' } else { "ds=$(Get-Ds)!$rc" }
}
# ค่าเดียวกับสวิตช์ "Notify me when a restart is required" ในหน้า Settings : แค่แจ้ง ผู้ใช้กดเอง
function Set-Notify([string]$Key) {
    $n = 'RestartNotificationsAllowed2'; $cur = Get-Val $Key $n
    if ($Mode -eq 'undo') {
        if (-not (Test-Path -LiteralPath $BckNt)) { return 'nt=nosave' }
        $old = "$(Get-Content -LiteralPath $BckNt -TotalCount 1)"
        if ($old -eq '-') { Remove-ItemProperty -LiteralPath $Key -Name $n -ErrorAction SilentlyContinue } else { Set-ItemProperty -LiteralPath $Key -Name $n -Value ([int]$old) }
        return 'nt=back'
    }
    if ($cur -eq 1) { return 'nt=was' }
    if (-not (Test-Path -LiteralPath $Key)) { return 'nt=-' }
    if (-not (Test-Path -LiteralPath $BckNt)) { Set-Content -LiteralPath $BckNt -Encoding ascii -Value $(if ($null -eq $cur) { '-' } else { "$cur" }) }
    $null = New-ItemProperty -LiteralPath $Key -Name $n -Value 1 -PropertyType DWord -Force
    'nt=on'
}

# ---- อ่านอย่างเดียว
function Get-Skew {
    try {
        $q = [Net.HttpWebRequest]::Create($DateUrl); $q.Timeout = 10000; $q.CachePolicy = New-Object Net.Cache.RequestCachePolicy('NoCacheNoStore')
        $r = $q.GetResponse(); try { $h = $r.Headers['Date'] } finally { $r.Close() }
        $h = [DateTimeOffset]::Parse($h, $Inv).UtcDateTime
        $d = ((Get-Date).ToUniversalTime().AddHours($ClockAdd) - $h).TotalHours
        if ([Math]::Abs($d) -ge 0.1) { 'sk=' + $d.ToString('0.0', $Inv) + 'h' }
    } catch { 'sk=?' }
}
function Get-Sd {
    $n = "$(Get-Val $SdKey 'ProfileName')"
    if (-not $n) { return }
    if ($n -notmatch '^[A-Za-z0-9]{3,40}$') { $n = 'other' }
    $c = @([regex]::Matches("$(Get-Val $SdKey 'FailureDetails')", '0x([0-9A-Fa-f]{1,8})\b') | ForEach-Object { $_.Groups[1].Value.ToUpper() } | Select-Object -First 2)
    $dt = if ("$(Get-Val $SdKey 'DateTime')" -match '^(\d\d)/(\d\d)/\d\d(\d\d)\b') { '@' + $Matches[3] + $Matches[1] + $Matches[2] }
    $n = $n -creplace '^Find', ''; if ($n.Length -gt 18) { $n = $n.Substring(0, 18) }
    'sd=' + ((@($n) + $c) -join ':') + $dt
}
function Get-Pe {
    $f = 'Windows\Panther\setuperr.log', 'Windows\Panther\NewOs\Panther\setuperr.log', '$WINDOWS.~BT\Sources\Panther\setuperr.log', '$WINDOWS.~BT\Sources\Rollback\setuperr.log' |
        ForEach-Object { Get-Item -LiteralPath (Join-Path $Root $_) -Force -ErrorAction SilentlyContinue } | Where-Object { $_.Length } | Sort-Object LastWriteTime | Select-Object -Last 1
    if (-not $f) { return }
    $t = @(Get-Content -LiteralPath $f.FullName -Tail 400) -join "`n"
    $g = [regex]::Matches($t, '\b0x([89CcDd][0-9A-Fa-f]{7})\b') | ForEach-Object { $_.Groups[1].Value.ToUpper() } | Group-Object | Sort-Object Count | Select-Object -Last 1
    if ($g) { 'pe=' + $g.Name + 'x' + $g.Count + '@' + $f.LastWriteTime.ToString('yyMMdd', $Inv) }
}
function Get-Red {
    $k = "$Sw\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TargetVersionUpgradeExperienceIndicators"
    $s = Get-ChildItem -LiteralPath $k -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^GE\d\dH\d$' } | Sort-Object PSChildName | Select-Object -Last 1
    if (-not $s) { return }
    $o = foreach ($n in 'RedReason', 'GatedBlockId') {
        $v = (@(Get-Val $s.PSPath $n) -join ',') -replace '[^A-Za-z0-9,]', ''
        if ($v -and $v -notin 'None', '0') { $v.Substring(0, [Math]::Min(24, $v.Length)) }
    }
    if ($o) { 'red=' + (@($o) -join '/') }
}
function Get-Pol {
    $k = "$Sw\Policies\Microsoft\Windows\WindowsUpdate"; $o = @()
    if (Get-Val $k 'WUServer') { $o += 'wsus' }
    if ("$(Get-Val $k 'TargetReleaseVersion')" -eq '1') { $o += 'target' }
    if ("$(Get-Val $k 'DeferFeatureUpdates')" -eq '1' -or "$(Get-Val $k 'DeferQualityUpdates')" -eq '1') { $o += 'defer' }
    if ("$(Get-Val $k 'DoNotConnectToWindowsUpdateInternetLocations')" -eq '1') { $o += 'nonet' }
    if ("$(Get-Val "$k\AU" 'NoAutoUpdate')" -eq '1') { $o += 'nau' }
    if ($o) { 'pol=' + ($o -join '+') }
}
function Get-History {
    if ($History) { return & $History }
    $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $n = [Math]::Min(300, $s.GetTotalHistoryCount())
    if ($n) { $s.QueryHistory(0, $n) }
}
# แยกจากเลข KB / รุ่น ไม่ใช่คำอังกฤษ (ชื่อบนเครื่องไทยเป็นภาษาไทย) ; ตัดนิยามไวรัส / MSRT / .NET ที่ลงได้แม้ตัวหลักล้ม (จะกลายเป็น C=ok ปลอม)
function Get-Hist {
    $rows = @(Get-History | Where-Object { $_ -and $_.ResultCode -ge 2 -and $_.Title -notmatch '(KB(2267602|4052623|890830|5007651)|\.NET)' })
    foreach ($t in 'F', 'C') {
        $m = @($rows | Where-Object { if ($t -eq 'C') { $_.Title -match 'KB\d{7}' } else { $_.Title -notmatch 'KB\d{7}' -and $_.Title -match '\b\d\dH\d\b' } } | Sort-Object Date -Descending)
        if (-not $m.Count) { "$t=-"; continue }
        $d = '@' + ([datetime]$m[0].Date).ToString('yyMMdd', $Inv)
        if ($m[0].ResultCode -le 3) { "$t=ok$d"; continue }
        $hr = $m[0].HResult
        "$t=" + ('{0:X8}' -f [int]$hr) + 'x' + @($m | Where-Object { $_.ResultCode -ge 4 -and $_.HResult -eq $hr }).Count + $d
    }
}

$step = 'id'; $bad = $false
try {
    $id = Get-AgentId
    $ux = "$Sw\Microsoft\WindowsUpdate\UX\Settings"
    $step = 'dosvc'
    if ($id -in $FixAgents -and $Mode) {
        $r = if ($Mode -eq 'undo') { Undo-DoSvc } elseif ((Get-Ds) -in 'D', 'L') { Repair-DoSvc } else { "ds=$(Get-Ds)" }
        $Items.Add($r); if ($r -match '^ds=(D!|nosave)|^ds=[AM]!') { $bad = $true }
        $step = 'notify'; $Items.Add((Set-Notify $ux))
    } else { $Items.Add("ds=$(Get-Ds)") }
    if ($Mode -eq 'undo') { Save-Result; if ($bad) { exit 2 }; exit 0 }

    # ส่วนอ่าน: ชิ้นไหนพังให้บอกชื่อชิ้น ไม่ทำให้ผลอื่นหาย
    $read = [ordered]@{
        rb = {
            $o = ''
            if (Test-Path -LiteralPath "$Sw\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") { $o += 'W' }
            if (Test-Path -LiteralPath "$Sw\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") { $o += 'C' }
            'rb=' + $(if ($o) { $o } else { '0' })
        }
        up = { $os = Get-CimInstance Win32_OperatingSystem; 'up=' + [int][Math]::Floor(($os.LocalDateTime - $os.LastBootUpTime).TotalDays) }
        sk = { Get-Skew }
        hist = { Save-Result 'hist=hang'; Get-Hist }   # COM ค้างจนถูก kill ที่ 300 วิ = ผลที่อ่านแล้วยังอยู่
        sd = { Get-Sd }
        pe = { Get-Pe }
        red = { Get-Red }
        fr = { $g = [int][Math]::Floor((New-Object IO.DriveInfo ($env:SystemDrive)).AvailableFreeSpace / 1GB); if ($g -lt 30) { "fr=$g" } }
        pol = { Get-Pol }
    }
    foreach ($k in $read.Keys) {
        $step = $k
        try { foreach ($v in @(& $read[$k])) { if ($v) { $Items.Add($v) } } }
        catch { $h = $_.Exception; while ($h.InnerException) { $h = $h.InnerException }; $Errs.Add($k + ':' + ('{0:X8}' -f $h.HResult)) }
    }
    if ($Errs.Count) { $Items.Insert(1, 'err=' + ($Errs -join ',')) }
    Save-Result
    if ($bad) { exit 2 }
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error $step line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
