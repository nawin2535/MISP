<#
ถอนโปรแกรมไม่พึงประสงค์รายเครื่อง (user อนุมัติ 25 ธ.ค. 69 ; RUN-QUEUE R-20261225-4) ; วิธีเดียวกับ 20261228-opera-remove.ps1
- แต่ละเครื่องถอนเฉพาะโปรแกรมใน $Plan ; เทียบด้วยโฟลเดอร์เต็ม ไม่เทียบชื่อ (WdmCompanionFilter ของ Windows ชื่อคล้าย Web Companion)
- ไม่รันตัวถอนของโปรแกรม (ไม่มีโหมดเงียบ + ของรายผู้ใช้อยู่ในที่ที่ผู้ใช้เขียนได้ = ยกสิทธิ์) ; ย้ายโฟลเดอร์เข้า BackupDir
- hold = ไม่แตะอะไรเลย (exit 2) เมื่อถอนแล้วเครื่องอาจบูต / ต่อเน็ตไม่ได้: live driver กำลังทำงาน , filter driver ถูกอ้างเป็นตัวกรองอุปกรณ์ ,
  ref service อื่นใช้ไฟล์ driver เดียวกัน , nosvc มีไฟล์ driver แต่หา service ไม่เจอ (ตรวจไม่ได้) , winsock DLL อยู่ใน Winsock
- 132 Norton = user อนุมัติ 28 ธ.ค. 69 (ไม่ใช่ตัวที่ซื้อ: ไม่มีโปรแกรม / service ในเครื่อง Defender ทำงาน)
- ไม่อยู่ในไฟล์นี้: ReasonLabs (076 084 151) -> 20261229-rv-remove.ps1
- 154 ทำ 2 จังหวะ: driver กรองเครือข่าย BdDci ทำงานอยู่ = แค่ปิดไม่ให้เปิดเอง (off=ok) ไม่หยุดสด (หยุดตัวกรองขณะใช้งาน = เสี่ยงจอฟ้า / เน็ตหลุด)
  หลัง Restart driver ไม่โหลดแล้วจึงถอนทั้งชุด ; Shut down ธรรมดาอาจไม่พอ (Fast Startup เก็บ driver ไว้) ; ข้อมูล 28 ธ.ค. ไม่มีกฎกรองถาวรที่พึ่ง driver
- open.txt = รอบก่อนยังไม่จบสะอาด (รอบนี้ต้องทำต่อ แม้โฟลเดอร์ถูกย้ายไปแล้ว) ; มีคำว่า wu = ยังค้างคืน Windows Update
ย้อนกลับ: แต่ละรอบอยู่ใน pupoff\<เวลา>\ ; moved.txt = ชื่อใน backup<tab>ที่เดิม (ย้ายกลับ) , reg-*.reg (reg import แล้ว Restart) , task-*.xml
ผล: dir/svc/run/task/lnk = จำนวนที่เก็บ , doc = ไฟล์สื่อ/เอกสารในโฟลเดอร์ที่ย้าย (อยู่ใน backup ; + = นับไม่จบใน 60 วิ) , px = proxy ในเครื่อง (off = ปิดให้ , ? = ของโปรแกรมอื่น / ไม่รู้เจ้าของ ไม่แตะ) ,
     wu = Start ของ wuauserv , left = ที่ยังเหลือ
#>
param([string]$ResultPath, [string]$BackupDir, [string]$TestRoot, [string]$TestReg, [string]$TestPlan)
$ErrorActionPreference = 'Stop'
$Plan = @{ '148' = 'cp', 'mg', 'dp'; '151' = , 'bt'; '111' = , 'bc'; '154' = , 'wc'; '100' = , 'ho'; '101' = , 'ws'; '132' = , 'ns' }
$App = @{
    cp = @{ Dir = 'Program Files\CleanPro', 'Program Files (x86)\CleanPro'; Name = '^CleanPro$' }
    mg = @{ User = , 'MediaGet2'; Name = '^MediaGet$' }
    bt = @{ User = , 'AppData\Roaming\BitTorrent'; Name = '^BitTorrent$' }
    bc = @{ Dir = 'Program Files\BitComet', 'Program Files (x86)\BitComet'; Name = '^BitComet( \d|$)' }
    wc = @{ Dir = 'Program Files\Lavasoft\Web Companion', 'Program Files (x86)\Lavasoft\Web Companion', 'ProgramData\Lavasoft\Web Companion'; Name = '^Web Companion$'
        Drv = 'BdDci'; File = 'Windows\System32\drivers\bddci.sys'; Prep = 'BdDci', 'DCIService' }
    ho = @{ Dir = 'Program Files\Hola', 'Program Files (x86)\Hola'; Name = '^Hola( |$)' }
    ws = @{ Dir = 'Program Files\NoVirusThanks\Win Update Stop', 'Program Files (x86)\NoVirusThanks\Win Update Stop'; Name = '^NoVirusThanks Win Update Stop' }
    # ตัวติดตั้ง Norton Security Scan (ของแถมฟรี) ที่ task ปลุกซ้ำ ; ไม่แตะ Norton ที่ติดตั้งใน Program Files
    ns = @{ Dir = , 'ProgramData\NortonInstaller'; Name = '^NortonInstaller$' }
    dp = @{ Drv = 'disproc'; File = 'Windows\System32\drivers\360disproc64.sys' }
}
$Base = if ($TestRoot) { $TestRoot } else { $env:SystemDrive }
$Lm = if ($TestReg) { "$TestReg\LM" } else { 'Registry::HKEY_LOCAL_MACHINE' }
$Cv = 'Software\Microsoft\Windows\CurrentVersion'
$Cv32 = 'Software\WOW6432Node\Microsoft\Windows\CurrentVersion'
$Inet = "$Cv\Internet Settings"
$DocRx = '(?i)^\.(mkv|mp4|avi|mov|wmv|mp3|iso|zip|rar|7z|pdf|docx?|xlsx?|pptx?|psd|jpe?g)$'
$c = @{ dir = 0; svc = 0; run = 0; task = 0; lnk = 0; skip = 0; fail = 0 }
$px = '-'; $wu = '-'; $Seq = 0
$Wsh = New-Object -ComObject WScript.Shell

function Get-AgentId {
    $f = if ($TestRoot) { "$TestRoot\client.keys" } else { Join-Path ${env:ProgramFiles(x86)} 'ossec-agent\client.keys' }
    if ("$(Get-Content -LiteralPath $f -TotalCount 1 -ErrorAction SilentlyContinue)" -match '^\s*(\d{3,})\s') { $Matches[1] }
}
function Get-Users {
    if ($TestRoot) { return [pscustomobject]@{ Path = "$TestRoot\Users\u"; Reg = "$TestReg\U"; Sid = 'test' } }
    Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special -and $_.LocalPath -and (Test-Path -LiteralPath $_.LocalPath) } | ForEach-Object {
        [pscustomobject]@{ Path = $_.LocalPath; Reg = "Registry::HKEY_USERS\$($_.SID)"; Sid = $_.SID }
    }
}
function Get-Svcs {
    if ($TestRoot) { return @(Import-Csv -LiteralPath "$TestRoot\svc.csv") }
    @(Get-CimInstance Win32_BaseService -Property Name, State, StartMode, PathName | Select-Object Name, State, StartMode, PathName)
}
function Invoke-Sc([string[]]$A) {
    if ($TestRoot) {
        Add-Content -LiteralPath "$TestRoot\sc.log" -Value ($A -join ' ')
        if ($A[0] -eq 'delete') { $keep = @(Get-Svcs | Where-Object { $_.Name -ne $A[1] }); $keep | Export-Csv -LiteralPath "$TestRoot\svc.csv" -NoTypeInformation }
        return $(if ($A[1] -eq 'wuauserv' -and (Test-Path -LiteralPath "$TestRoot\sc.fail")) { 5 } else { 0 })
    }
    $null = & "$env:SystemRoot\System32\sc.exe" $A
    $LASTEXITCODE
}
# งานย่อยพัง 1 ชิ้น = นับ fail แล้วทำต่อ ; ไม่งั้นไฟล์เดียวที่ถูกเปิดค้างทำให้ขั้นหลัง (คืน Windows Update) ไม่ถูกทำทุกรอบ
function Step([scriptblock]$Do) { try { & $Do } catch { $c.fail++ } }
# path ตัวโปรแกรมอยู่ใต้โฟลเดอร์ที่จะถอนไหม (ค่าใน registry / service มี " และ \??\ นำหน้าได้)
function Test-InDirs([string]$S, $Dirs) {
    $s = ($S -replace '^[\s"]+', '') -replace '^\\\?\?\\', ''
    foreach ($d in $Dirs) { if ($s.StartsWith("$d\", [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    $false
}
function Test-PlainPath([string]$Root, [string]$Rel) {
    $p = $Root
    foreach ($s in $Rel.Split('\')) {
        $p = "$p\$s"
        if ((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    }
    $true
}
function Save-Key([string]$Key) {
    $script:Seq++
    $null = & "$env:SystemRoot\System32\reg.exe" export ($Key -replace '^Registry::', '') "$Bck\reg-$($script:Seq).reg" /y
    if ($LASTEXITCODE) { throw 'reg-export' }
}
# จดที่เดิมก่อนย้าย: ถูกตัดกลางคันก็ยังรู้ว่าของมาจากไหน
function Move-Item2([string]$From, [string]$Tag, [bool]$IsDir) {
    $script:Seq++
    $to = "$Tag-$($script:Seq)" + $(if (-not $IsDir) { "-$(Split-Path $From -Leaf)" })
    Add-Content -LiteralPath "$Bck\moved.txt" -Encoding UTF8 -Value "$to`t$From"
    if ($IsDir) { [IO.Directory]::Move($From, "$Bck\$to") } else { [IO.File]::Move($From, "$Bck\$to") }
    "$Bck\$to"
}
function Get-Proc($Dirs) { @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and (Test-InDirs $_.ExecutablePath $Dirs) }) }
function Get-Tasks($Dirs) {
    @(Get-ScheduledTask | Where-Object { @($_.Actions | Where-Object { $_.PSObject.Properties['Execute'] -and (Test-InDirs ([Environment]::ExpandEnvironmentVariables("$($_.Execute)")) $Dirs) }).Count })
}
# %APPDATA% ในค่าของผู้ใช้ต้องแปลงด้วยโฟลเดอร์ของผู้ใช้ ; สคริปต์รันเป็น SYSTEM ค่าที่ Windows แปลงให้จะเป็นของ SYSTEM
function Get-RunValues($H, $Dirs) {
    foreach ($rk in "$($H.Reg)\$Cv\Run", "$($H.Reg)\$Cv32\Run") {
        $k = Get-Item -LiteralPath $rk -ErrorAction SilentlyContinue
        if (-not $k) { continue }
        foreach ($v in $k.GetValueNames()) {
            $t = "$($k.GetValue($v, $null, 'DoNotExpandEnvironmentNames'))"
            if ($H.PSObject.Properties['Path']) {
                $t = $t.Replace('%APPDATA%', "$($H.Path)\AppData\Roaming").Replace('%LOCALAPPDATA%', "$($H.Path)\AppData\Local").Replace('%USERPROFILE%', $H.Path)
            }
            if (Test-InDirs ([Environment]::ExpandEnvironmentVariables($t)) $Dirs) { [pscustomobject]@{ Key = $rk; Name = $v } }
        }
    }
}
# ชื่อตรงอย่างเดียวไม่พอ: โปรแกรมชื่อเดียวกันที่ติดตั้งที่อื่นไม่ได้อยู่ในแผน ; ยกเว้นแบบ MSI ที่ไม่บอกโฟลเดอร์
function Get-Uninst([string]$Root, $Dirs, [string]$NameRx) {
    @(foreach ($r in "$Root\$Cv\Uninstall", "$Root\$Cv32\Uninstall") {
        Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue | Where-Object {
            $k = $_
            $vals = @('InstallLocation', 'UninstallString', 'DisplayIcon' | ForEach-Object { "$($k.GetValue($_))" } | Where-Object { $_ })
            @($vals | Where-Object { Test-InDirs "$_\" $Dirs }).Count -or
            ("$($k.GetValue('DisplayName'))" -match $NameRx -and -not @($vals | Where-Object { $_ -notmatch '(?i)^"?(C:\\Windows\\(System32|SysWOW64|Installer)\\|msiexec)' }).Count)
        }
    })
}
# ให้ Windows แปลงเป้าหมายเอง: เครื่องที่แชร์ C:/Users เก็บ path ในไฟล์เป็นแบบเครือข่าย ค้นข้อความตรง ๆ ไม่เจอ
function Test-Lnk([string]$File, $Dirs) {
    try { Test-InDirs "$($Wsh.CreateShortcut($File).TargetPath)" $Dirs } catch { $false }
}
function Move-Lnks([string]$Root, [string]$Rel, $Dirs) {
    $d = "$Root\$Rel"
    if (-not (Test-Path -LiteralPath $d) -or -not (Test-PlainPath $Root $Rel)) { return }
    $all = @($d) + @(Get-ChildItem -LiteralPath $d -Directory -Force -ErrorAction SilentlyContinue | Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | ForEach-Object { $_.FullName })
    foreach ($x in $all) {
        foreach ($f in @(Get-ChildItem -LiteralPath $x -Filter '*.lnk' -File -Force -ErrorAction SilentlyContinue)) {
            if (Test-Lnk $f.FullName $Dirs) { Step { $null = Move-Item2 $f.FullName 'lnk' $false; $c.lnk++ } }
        }
    }
}
# ของที่ถอนแล้วเครื่องอาจบูต / ต่อเน็ตไม่ได้ -> คืนรายการเหตุผล ; มีข้อเดียวก็ไม่แตะทั้งเครื่อง
function Get-Hold($DrvSvcs, $Dirs, $Drvs, $Svcs, [bool]$Again) {
    foreach ($d in $Drvs) {
        $leaf = $d.File.Split('\')[-1]
        foreach ($s in $Svcs) { if ("$($s.PathName)".EndsWith("\$leaf", [StringComparison]::OrdinalIgnoreCase) -and -not ($d.Svc -and $s.Name -eq $d.Svc.Name)) { "ref:$($s.Name)" } }
        # รอบก่อนลบ service แล้วแต่ย้ายไฟล์ไม่ได้ = ตรวจไปแล้ว ทำต่อได้
        if (-not $d.Svc -and -not $Again -and (Test-Path -LiteralPath "$Base\$($d.File)")) { "nosvc:$leaf" }
    }
    foreach ($s in $DrvSvcs) { if ($s.State -ne 'Stopped') { "live:$($s.Name)" } }
    $names = @($DrvSvcs | ForEach-Object { $_.Name })
    if ($names) {
        foreach ($k in Get-ChildItem -LiteralPath "$Lm\SYSTEM\CurrentControlSet\Control\Class" -ErrorAction SilentlyContinue) {
            foreach ($v in 'UpperFilters', 'LowerFilters') { foreach ($f in @($k.GetValue($v))) { if ($f -and $f -in $names) { "filter:$f" } } }
        }
    }
    foreach ($k in Get-ChildItem -LiteralPath "$Lm\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters" -Recurse -ErrorAction SilentlyContinue) {
        $t = "$($k.GetValue('LibraryPath'))"
        $b = $k.GetValue('PackedCatalogItem')
        if ($b -is [byte[]] -and $b.Length -gt 260) { $t = ([Text.Encoding]::Default.GetString($b, 0, 260) -split "`0")[0] }
        if ($t -and (Test-InDirs ([Environment]::ExpandEnvironmentVariables($t)) $Dirs)) { 'winsock' }
    }
}
# ปิดเฉพาะ proxy ที่ทั้งค่าชี้กลับเข้าเครื่อง และเจ้าของพอร์ต = โปรแกรมที่จะถอน (เรียกก่อนหยุด process)
# พอร์ตไม่มีใครเปิด = ไม่รู้เจ้าของ ปิดเฉพาะโปรแกรมที่ตั้ง proxy เอง (wc ho) หรือรอบก่อนปิดไม่สำเร็จแล้ว process หยุดไปแล้ว
function Clear-LoopProxy($U, $Dirs, [bool]$DeadIsOurs) {
    $k = Get-Item -LiteralPath "$($U.Reg)\$Inet" -ErrorAction SilentlyContinue
    if (-not $k) { return }
    foreach ($v in 'ProxyServer', 'AutoConfigURL') {
        if ($v -eq 'ProxyServer' -and -not $k.GetValue('ProxyEnable')) { continue }
        $t = "$($k.GetValue($v))"
        if ($t -notmatch '(127\.0\.0\.1|localhost):\d') { continue }
        $rx = if ($v -eq 'ProxyServer') { '^(?:(?:[a-z]+=)?(?:https?://)?(?:127\.0\.0\.1|localhost):(\d{2,5})(?:;|$))+$' } else { '^https?://(?:127\.0\.0\.1|localhost):(\d{2,5})(?:/|$)' }
        if ($t -notmatch $rx) { if ($script:px -eq '-') { $script:px = '?' }; continue }
        $port = [int]$Matches[1]
        $open = @([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | Where-Object { $_.Port -eq $port }).Count
        if ($open) {
            $own = @(Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue | ForEach-Object { $_.OwningProcess })
            $mine = @(Get-Proc $Dirs | Where-Object { $_.ProcessId -in $own }).Count
        } else { $mine = $DeadIsOurs }
        if (-not $mine) { if ($script:px -eq '-') { $script:px = '?' }; continue }
        Save-Key "$($U.Reg)\$Inet"
        if ($v -eq 'ProxyServer') { Set-ItemProperty -LiteralPath "$($U.Reg)\$Inet" -Name ProxyEnable -Value 0 } else { Remove-ItemProperty -LiteralPath "$($U.Reg)\$Inet" -Name $v -Force }
        $script:px = 'off'
    }
}
function Remove-Svc($S) {
    if (-not $TestRoot) { Save-Key "Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\$($S.Name)" }
    $null = Invoke-Sc 'config', $S.Name, 'start=', 'disabled'   # ก่อนหยุด: กัน recovery เปิดกลับ
    if ($S.State -ne 'Stopped') { $null = Invoke-Sc 'stop', $S.Name }
    if ((Invoke-Sc 'delete', $S.Name) -notin 0, 1072) { throw 'sc-delete' }
    $c.svc++
}
# จำกัดเวลา: ฟลีตตัดที่ 300 วิ ; ข้ามทางลัดโฟลเดอร์ กันนับวนออกนอก backup
function Measure-Doc($Roots) {
    $sw = [Diagnostics.Stopwatch]::StartNew(); $n = 0
    $q = New-Object System.Collections.Generic.Queue[string]
    foreach ($r in $Roots) { $q.Enqueue($r) }
    while ($q.Count -and $sw.Elapsed.TotalSeconds -lt 60) {
        foreach ($i in @(Get-ChildItem -LiteralPath $q.Dequeue() -Force -ErrorAction SilentlyContinue)) {
            if (-not $i.PSIsContainer) { if ($i.Extension -match $DocRx) { $n++ } } elseif (-not ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $q.Enqueue($i.FullName) }
        }
    }
    "$n$(if ($q.Count) { '+' })"
}
function Write-Result([string]$Text) { Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $Text }

try {
    $id = if ($TestPlan) { $TestPlan } else { Get-AgentId }
    if (-not $id) { Write-Result 'no-id'; exit 2 }   # อ่านไม่ได้ชั่วคราว (agent กำลัง restart) ห้ามจบถาวร
    $tags = @($Plan[$id] | Where-Object { $_ })
    if (-not $tags) { Write-Result 'no-plan'; exit 0 }
    $tag = $tags -join '+'
    $top = Join-Path $BackupDir 'pupoff'
    $pend = Join-Path $top 'pending-sid.txt'      # ย้ายโฟลเดอร์แล้วแต่ registry ผู้ใช้ยังไม่โหลด (ไม่ได้ login)
    $wait = @(if (Test-Path -LiteralPath $pend) { Get-Content -LiteralPath $pend })
    $open = Join-Path $top 'open.txt'
    $again = Test-Path -LiteralPath $open
    $users = @(Get-Users)
    $rels = @($tags | ForEach-Object { $App[$_].Dir } | Where-Object { $_ })
    $urels = @($tags | ForEach-Object { $App[$_].User } | Where-Object { $_ })
    $nameRx = @($tags | ForEach-Object { $App[$_].Name } | Where-Object { $_ }) -join '|'
    $dirs = @($rels | ForEach-Object { "$Base\$_" }) + @(foreach ($u in $users) { foreach ($r in $urels) { "$($u.Path)\$r" } })
    $svcs = @(Get-Svcs)
    $drvs = @(foreach ($t in $tags) {
        $a = $App[$t]
        if (-not $a.Drv) { continue }
        [pscustomobject]@{ File = $a.File; Svc = $svcs | Where-Object { $_.Name -eq $a.Drv -and "$($_.PathName)".EndsWith("\$($a.File.Split('\')[-1])", [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1 }
    })
    $mySvc = @($svcs | Where-Object { Test-InDirs $_.PathName $dirs }) + @($drvs | Where-Object { $_.Svc } | ForEach-Object { $_.Svc })
    $hives = @([pscustomobject]@{ Reg = $Lm; Sid = 'lm' }) + $users
    $w = $svcs | Where-Object { $_.Name -eq 'wuauserv' } | Select-Object -First 1
    $found = @($dirs | Where-Object { Test-Path -LiteralPath $_ }).Count + $mySvc.Count + @(Get-Tasks $dirs).Count + @($drvs | Where-Object { Test-Path -LiteralPath "$Base\$($_.File)" }).Count
    # คืน Windows Update เฉพาะเมื่อเจอตัวที่ปิดมัน (หรือรอบก่อนเจอแล้วคืนไม่สำเร็จ) ; ถูกปิดด้วยเหตุอื่น = ไม่แตะ
    $wuOff = 'ws' -in $tags -and $w -and $w.StartMode -eq 'Disabled' -and ($found -or ($again -and 'wu' -in @(Get-Content -LiteralPath $open)))
    $found += $wait.Count + [int]$again
    foreach ($h in $hives) { $found += @(Get-Uninst $h.Reg $dirs $nameRx).Count + @(Get-RunValues $h $dirs).Count }
    if (-not $found) { Write-Result "$tag not-found"; exit 0 }
    $hold = @(Get-Hold @($mySvc | Where-Object { $_.PathName -match '(?i)\.sys$' }) $dirs $drvs $svcs $again | Select-Object -Unique)
    $Bck = Join-Path $top (Get-Date).ToString('yyyyMMdd-HHmmss-fff', [Globalization.CultureInfo]::InvariantCulture)   # แยกรอบ: ห้ามทับ backup รอบก่อน
    if ($hold) {
        $prep = @($tags | ForEach-Object { $App[$_].Prep } | Where-Object { $_ })
        $off = ''
        # ติดแค่ driver ที่เตรียมปิดได้ = ปิดการเปิดเองไว้ รอ Restart ; ติดเหตุอื่นด้วย = ไม่แตะเลย
        if ($prep -and -not @($hold | Where-Object { $_ -notin @($prep | ForEach-Object { "live:$_" }) })) {
            $todo = @($mySvc | Where-Object { $_.Name -in $prep -and $_.StartMode -ne 'Disabled' })
            if ($todo) { $null = New-Item -ItemType Directory -Path $Bck -Force }
            foreach ($s in $todo) {
                Step {
                    if (-not $TestRoot) { Save-Key "Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\$($s.Name)" }
                    if (Invoke-Sc 'config', $s.Name, 'start=', 'disabled') { throw 'sc-config' }
                }
            }
            $off = " off=$(if ($c.fail) { 'fail' } else { 'ok' }) need-restart"
        }
        Write-Result "$tag hold=$($hold -join ',')$off"
        exit 2
    }

    $null = New-Item -ItemType Directory -Path $Bck -Force
    Set-Content -LiteralPath $open -Encoding ascii -Value $(if ($wuOff) { 'wu' } else { '-' })
    $nohive = @(foreach ($u in $users) {
        if (-not (Test-Path -LiteralPath "$($u.Reg)\Software") -and ($u.Sid -in $wait -or @($urels | Where-Object { Test-Path -LiteralPath "$($u.Path)\$_" }).Count)) { $u.Sid }
    })
    if ($nohive) { Set-Content -LiteralPath $pend -Encoding ascii -Value $nohive }

    foreach ($u in $users) { Step { Clear-LoopProxy $u $dirs ($again -or 'wc' -in $tags -or 'ho' -in $tags) } }
    # ตัวเปิดเองก่อน process ไม่งั้นถูกเปิดกลับ
    foreach ($t in Get-Tasks $dirs) {
        Step {
            $script:Seq++
            Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath | Set-Content -LiteralPath "$Bck\task-$($script:Seq).xml" -Encoding UTF8
            Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Confirm:$false
            $c.task++
        }
    }
    foreach ($h in $hives) {
        foreach ($g in @(Get-RunValues $h $dirs | Group-Object Key)) {
            Step { Save-Key $g.Name; foreach ($v in $g.Group) { Remove-ItemProperty -LiteralPath $v.Key -Name $v.Name -Force; $c.run++ } }
        }
        foreach ($k in Get-Uninst $h.Reg $dirs $nameRx) { Step { Save-Key "Registry::$($k.Name)"; Remove-Item -LiteralPath "Registry::$($k.Name)" -Recurse -Force } }
    }
    foreach ($s in $mySvc) { Step { Remove-Svc $s } }
    for ($i = 0; $i -lt 6 -and ($p = Get-Proc $dirs); $i++) {
        $p | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        Start-Sleep -Seconds 2
    }
    # Win Update Stop ปิด service ของ Windows Update ไว้ : คืนหลังตัวมันหยุดแล้ว
    if ($w -and 'ws' -in $tags) {
        $wu = "$($w.StartMode)"
        if ($wuOff) { $wu = "Disabled>$(if (Invoke-Sc 'config', 'wuauserv', 'start=', 'demand') { $c.fail++; 'fail' } else { 'Manual' })" }
    }
    foreach ($d in $drvs) { if (Test-Path -LiteralPath "$Base\$($d.File)") { Step { $null = Move-Item2 "$Base\$($d.File)" 'drv' $false } } }
    $moved = @()
    $todo = @($rels | ForEach-Object { [pscustomobject]@{ Root = $Base; Rel = $_ } }) + @(foreach ($u in $users) { foreach ($r in $urels) { [pscustomobject]@{ Root = $u.Path; Rel = $r } } })
    foreach ($x in $todo) {
        $d = "$($x.Root)\$($x.Rel)"
        if (-not (Test-Path -LiteralPath $d)) { continue }
        if (-not (Test-PlainPath $x.Root $x.Rel)) { $c.skip++; continue }
        $ok = $false
        for ($i = 0; $i -lt 3 -and -not $ok; $i++) {
            try { $moved += Move-Item2 $d 'dir' $true; $c.dir++; $ok = $true } catch { Start-Sleep -Seconds 2 }
        }
        if (-not $ok) { $c.skip++ }
    }
    foreach ($u in $users) {
        foreach ($r in 'Desktop', 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs', 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar') { Step { Move-Lnks $u.Path $r $dirs } }
    }
    foreach ($r in 'ProgramData\Microsoft\Windows\Start Menu\Programs', 'Users\Public\Desktop') { Step { Move-Lnks $Base $r $dirs } }
    if (-not $nohive) { Remove-Item -LiteralPath $pend -Force -ErrorAction SilentlyContinue }

    $left = @($dirs | Where-Object { Test-Path -LiteralPath $_ }).Count + (Get-Proc $dirs).Count + (Get-Tasks $dirs).Count
    $now = @(Get-Svcs)
    $left += @($now | Where-Object { $_.Name -in @($mySvc | ForEach-Object { $_.Name }) }).Count + @($drvs | Where-Object { Test-Path -LiteralPath "$Base\$($_.File)" }).Count
    foreach ($h in $hives) { $left += @(Get-RunValues $h $dirs).Count + @(Get-Uninst $h.Reg $dirs $nameRx).Count }
    $clean = -not ($left -or $nohive -or $c.fail -or $c.skip)
    if ($clean) { Remove-Item -LiteralPath $open -Force }
    $fmt = '{0} dir={1} svc={2} run={3} task={4} lnk={5} doc={6} px={7} wu={8} skip={9} fail={10} nohive={11} left={12}'
    # เขียนผลก่อนนับไฟล์: นับช้าแค่ไหนผลการถอนก็ไม่หาย
    foreach ($doc in '?', $null) {
        if ($null -eq $doc) { $doc = Measure-Doc $moved }
        Write-Result ($fmt -f $tag, $c.dir, $c.svc, $c.run, $c.task, $c.lnk, $doc, $px, $wu, $c.skip, $c.fail, $nohive.Count, $left)
    }
    if ($clean) { exit 0 }
    exit 2
} catch {
    Write-Result "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
