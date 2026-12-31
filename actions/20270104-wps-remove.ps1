<#
ถอน WPS Office ที่ลงรายผู้ใช้ (user อนุมัติ 31 ธ.ค. 69) + คืนการเปิดไฟล์เอกสารให้ Microsoft Office
- ไม่รันตัวถอนของ WPS: อยู่ในโฟลเดอร์ที่ผู้ใช้เขียนได้ = ยกสิทธิ์เป็น SYSTEM ; ย้ายโฟลเดอร์เข้า BackupDir แทน (ย้อนได้)
- ไม่แตะเอกสารของผู้ใช้ รวมโฟลเดอร์ WPS Cloud Files ในโปรไฟล์ (รายงานจำนวนอย่างเดียว)
- hold = ไม่แตะอะไรเลย (exit 2): no-office ไม่มี Word ของ Microsoft ในเครื่อง (ถอนแล้วเปิดเอกสารไม่ได้) ,
  machine มี WPS แบบลงทั้งเครื่อง (อยู่นอกแผน) , inuse=N หน้าต่างแก้เอกสารของ WPS เปิดอยู่ (ปิดให้ = งานที่ยังไม่บันทึกหาย)
- registry ของผู้ใช้ยังไม่โหลด (ไม่ได้ login) = ไม่แตะผู้ใช้คนนั้น รอรอบหน้า (nohive)
- DLL ของ WPS ที่ Explorer โหลดค้าง = ย้ายโฟลเดอร์ไม่ได้ (skip) ; รอบนี้ตัดการลงทะเบียนแล้ว หลัง login ใหม่รอบหน้าย้ายได้
ย้อนกลับ: wpsoff\<เวลา>\ ; moved.txt = ชื่อใน backup<tab>ที่เดิม , reg-*.reg (reg import) , task-*.xml
ผล: dir/run/task/cls/ext/lnk = จำนวนที่เก็บ , mb = ขนาดที่ย้าย , doc = เอกสารในโฟลเดอร์ที่ย้าย (อยู่ใน backup) , cloud = ไฟล์ใน WPS Cloud Files ,
     word = docx กลับไปเปิดด้วย Word (y/n) , soft = ค่าโปรแกรมเริ่มต้นที่ Windows ไม่ให้ลบ (ไม่ใช่ล้ม) , left = ที่ยังเหลือ
#>
param([string]$ResultPath, [string]$BackupDir, [string]$TestRoot, [string]$TestReg)
$ErrorActionPreference = 'Stop'
$Cv = 'Software\Microsoft\Windows\CurrentVersion'
$Rx = '(?i)\\AppData\\(Local|Roaming)\\Kingsoft\\'
$ProgRx = '(?i)^(KWPS|KET|KWPP|WPS)\.'
$Rels = 'AppData\Local\Kingsoft', 'AppData\Roaming\Kingsoft'
$LnkDirs = 'Desktop', 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs', 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar'
$DocRx = '(?i)^\.(docx?|xlsx?|pptx?|pdf|wps|et|dps|csv|rtf)$'
$Base = if ($TestRoot) { $TestRoot } else { $env:SystemDrive }
$c = @{ dir = 0; run = 0; task = 0; cls = 0; ext = 0; lnk = 0; skip = 0; fail = 0; soft = 0 }
$Seq = 0
$Wsh = New-Object -ComObject WScript.Shell

function Get-Users {
    if ($TestRoot) { return [pscustomobject]@{ Path = "$TestRoot\Users\u"; Reg = "$TestReg\U"; Cls = "$TestReg\U_Classes" } }
    Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special -and $_.LocalPath -and (Test-Path -LiteralPath $_.LocalPath) } | ForEach-Object {
        [pscustomobject]@{ Path = $_.LocalPath; Reg = "Registry::HKEY_USERS\$($_.SID)"; Cls = "Registry::HKEY_USERS\$($_.SID)_Classes" }
    }
}
function Test-Mine([string]$S) { $S -match $Rx -and (-not $TestRoot -or $S.IndexOf($TestRoot, [StringComparison]::OrdinalIgnoreCase) -ge 0) }
function Get-Proc { @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and (Test-Mine $_.ExecutablePath) }) }
# ตัวแก้เอกสารที่มีชื่อไฟล์ในคำสั่ง หรือไม่มีพารามิเตอร์เลย (เปิดจาก shortcut) ; ตัวเบื้องหลังของ WPS มีพารามิเตอร์ /... เสมอ
function Get-Editor {
    @(Get-Proc | Where-Object {
        if ($_.Name -notmatch '(?i)^(wps|et|wpp|wpspdf)\.exe$') { return $false }
        $a = ("$($_.CommandLine)" -replace '^\s*("[^"]*"|\S+)', '').Trim()
        -not $a -or $a -match '(?i)\.(docx?|docm|xlsx?|xlsm|pptx?|pdf|wps|et|dps|csv|rtf|txt)\b'
    })
}
function Get-Tasks {
    @(Get-ScheduledTask | Where-Object { @($_.Actions | Where-Object { $_.PSObject.Properties['Execute'] -and (Test-Mine ([Environment]::ExpandEnvironmentVariables("$($_.Execute)"))) }).Count })
}
function Get-Def([string]$Key) { $k = Get-Item -LiteralPath $Key -ErrorAction SilentlyContinue; if ($k) { "$($k.GetValue(''))" } }
function Get-Sub([string]$Key) { @(Get-ChildItem -LiteralPath $Key -ErrorAction SilentlyContinue) }
function Get-Run($U) {
    $k = Get-Item -LiteralPath "$($U.Reg)\$Cv\Run" -ErrorAction SilentlyContinue
    if ($k) { @($k.GetValueNames() | Where-Object { Test-Mine "$($k.GetValue($_))" }) }
}
function Get-Uninst($U) { @(Get-Sub "$($U.Reg)\$Cv\Uninstall" | Where-Object { (Test-Mine "$($_.GetValue('UninstallString'))") -or (Test-Mine "$($_.GetValue('DisplayIcon'))") }) }
function Step([scriptblock]$Do) { try { & $Do } catch { $c.fail++ } }
function Save-Key([string]$Key) {
    $script:Seq++
    $null = & "$env:SystemRoot\System32\reg.exe" export ($Key -replace '^Registry::', '') "$Bck\reg-$($script:Seq).reg" /y
    if ($LASTEXITCODE) { throw 'reg-export' }
}
function Remove-Key([string]$Key, [string]$Count) {
    if (-not (Test-Path -LiteralPath $Key)) { return }
    Save-Key $Key
    Remove-Item -LiteralPath $Key -Recurse -Force
    if ($Count) { $c[$Count]++ }
}
function Remove-Val([string]$Key, [string]$Name) {
    $script:Seq++
    $k = Get-Item -LiteralPath $Key
    Add-Content -LiteralPath "$Bck\values.txt" -Encoding UTF8 -Value "$Key`t$Name`t$($k.GetValue($Name))"
    # provider ของ PowerShell ลบค่า default ไม่ได้
    $w = if ($Key -match '^Registry::HKEY_USERS\\(.+)$') { [Microsoft.Win32.Registry]::Users.OpenSubKey($Matches[1], $true) } else { [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(($Key -replace '^Registry::HKEY_CURRENT_USER\\', ''), $true) }
    try { $w.DeleteValue($Name, $false) } finally { $w.Close() }
}
# ชั้นใดชั้นหนึ่งใต้โปรไฟล์เป็น junction = ปลายทางอาจเป็นโฟลเดอร์ระบบ ห้ามย้ายด้วยสิทธิ์ SYSTEM
function Test-PlainPath([string]$Root, [string]$Rel) {
    $p = $Root
    foreach ($s in $Rel.Split('\')) {
        $p = "$p\$s"
        if ((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    }
    $true
}
function Move-Item2([string]$From, [string]$Tag, [bool]$IsDir) {
    $script:Seq++
    $to = "$Bck\$Tag-$($script:Seq)$(if (-not $IsDir) { '.lnk' })"
    Add-Content -LiteralPath "$Bck\moved.txt" -Encoding UTF8 -Value "$(Split-Path $to -Leaf)`t$From"
    if ($IsDir) { [IO.Directory]::Move($From, $to) } else { [IO.File]::Move($From, $to) }
    $to
}
# คลาสของผู้ใช้ทับคลาสของ Office ทั้งเครื่อง: ลบเฉพาะที่ชี้เข้า WPS แล้ว Windows กลับไปใช้ของ Office เอง
function Clear-Classes($U) {
    $gone = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
    foreach ($root in "$($U.Cls)\CLSID", "$($U.Cls)\WOW6432Node\CLSID") {
        foreach ($k in Get-Sub $root) {
            if (@('LocalServer32', 'LocalServer', 'InprocServer32', 'InprocHandler32' | Where-Object { Test-Mine "$(Get-Def "Registry::$($k.Name)\$_")" }).Count) {
                $null = $gone.Add($k.PSChildName); Step { Remove-Key "Registry::$($k.Name)" 'cls' }
            }
        }
    }
    foreach ($k in Get-Sub "$($U.Cls)\TypeLib") {
        if (@(Get-ChildItem -LiteralPath "Registry::$($k.Name)" -Recurse -ErrorAction SilentlyContinue | Where-Object { Test-Mine "$($_.GetValue(''))" }).Count) { Step { Remove-Key "Registry::$($k.Name)" 'cls' } }
    }
    foreach ($k in Get-Sub $U.Cls) {
        if ($k.PSChildName -match '^(\.|CLSID$|TypeLib$|Interface$|WOW6432Node$|Local Settings$)') { continue }
        $cmd = @(Get-Sub "Registry::$($k.Name)\shell" | Where-Object { Test-Mine "$(Get-Def "Registry::$($_.Name)\command")" }).Count
        if ($k.PSChildName -match $ProgRx -or ($cmd -and $k.PSChildName -notmatch '^(\*|Directory|Folder|Drive|AllFilesystemObjects)$')) { $null = $gone.Add($k.PSChildName); Step { Remove-Key "Registry::$($k.Name)" 'cls' } }
    }
    foreach ($k in Get-Sub $U.Cls) {
        $key = "Registry::$($k.Name)"
        if ($k.PSChildName -like '.*') {
            $d = "$($k.GetValue(''))"
            if ($d -and ($gone.Contains($d) -or $d -match $ProgRx)) { Step { Remove-Val $key ''; $c.ext++ } }
            $o = Get-Item -LiteralPath "$key\OpenWithProgids" -ErrorAction SilentlyContinue
            if ($o) { foreach ($v in @($o.GetValueNames() | Where-Object { $_ -and ($gone.Contains($_) -or $_ -match $ProgRx) })) { Step { Remove-Val "$key\OpenWithProgids" $v } } }
        } elseif ($k.PSChildName -notmatch '^(\*|Directory|Folder|Drive|AllFilesystemObjects)$') { continue }
        foreach ($s in @(Get-ChildItem -LiteralPath "$key\shellex" -Recurse -ErrorAction SilentlyContinue)) {
            if ($gone.Contains($s.PSChildName) -or $gone.Contains("$($s.GetValue(''))")) { Step { Remove-Key "Registry::$($s.Name)" 'cls' } }
        }
    }
    $ph = Get-Item -LiteralPath "$($U.Reg)\$Cv\PreviewHandlers" -ErrorAction SilentlyContinue
    if ($ph) { foreach ($v in @($ph.GetValueNames() | Where-Object { $gone.Contains($_) })) { Step { Remove-Val "$($U.Reg)\$Cv\PreviewHandlers" $v } } }
    # โปรแกรมเริ่มต้นที่ผู้ใช้เลือกไว้เป็น WPS: ลบ key ทิ้ง Windows กลับไปใช้ค่าของ Office ; บางนามสกุล (pdf) Windows ล็อกไว้
    foreach ($e in Get-Sub "$($U.Reg)\$Cv\Explorer\FileExts") {
        foreach ($n in 'UserChoice', 'UserChoiceLatest') {
            $key = "Registry::$($e.Name)\$n"
            $p = "$((Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue).ProgId)$((Get-ItemProperty -LiteralPath "$key\ProgId" -ErrorAction SilentlyContinue).ProgId)"
            if ($p -and ($gone.Contains($p) -or $p -match $ProgRx)) { try { Remove-Key $key 'ext' } catch { $c.soft++ } }
        }
    }
}
function Move-Lnks([string]$Root, [string]$Rel) {
    $d = "$Root\$Rel"
    if (-not (Test-Path -LiteralPath $d) -or -not (Test-PlainPath $Root $Rel)) { return }
    $all = @($d) + @(Get-ChildItem -LiteralPath $d -Directory -Force -ErrorAction SilentlyContinue | Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | ForEach-Object { $_.FullName })
    foreach ($f in @($all | ForEach-Object { Get-ChildItem -LiteralPath $_ -Filter '*.lnk' -File -Force -ErrorAction SilentlyContinue })) {
        $t = try { "$($Wsh.CreateShortcut($f.FullName).TargetPath)" } catch { '' }
        if (Test-Mine $t) { Step { $null = Move-Item2 $f.FullName 'lnk' $false; $c.lnk++ } }
    }
}
# ฟลีตตัดงานที่ 300 วิ ; ไม่เดินเข้าทางลัดโฟลเดอร์
function Measure-Dirs($Roots) {
    $sw = [Diagnostics.Stopwatch]::StartNew(); $n = 0; $b = [long]0
    $q = New-Object System.Collections.Generic.Queue[string]
    foreach ($r in $Roots) { if ($r) { $q.Enqueue($r) } }
    while ($q.Count -and $sw.Elapsed.TotalSeconds -lt 40) {
        foreach ($i in @(Get-ChildItem -LiteralPath $q.Dequeue() -Force -ErrorAction SilentlyContinue)) {
            if (-not $i.PSIsContainer) { $b += $i.Length; if ($i.Extension -match $DocRx) { $n++ } } elseif (-not ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $q.Enqueue($i.FullName) }
        }
    }
    $p = if ($q.Count) { '+' }
    [pscustomobject]@{ Doc = "$n$p"; Mb = "$([int]($b / 1MB))$p" }
}
function Test-Word {
    foreach ($p in 'Program Files', 'Program Files (x86)') { if (@(Get-ChildItem -Path "$Base\$p\Microsoft Office\root\Office*\WINWORD.EXE", "$Base\$p\Microsoft Office\Office*\WINWORD.EXE" -ErrorAction SilentlyContinue).Count) { return $true } }
    $false
}
function Write-Result([string]$Text) { Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $Text }

try {
    $top = Join-Path $BackupDir 'wpsoff'
    $open = Join-Path $top 'open.txt'    # รอบก่อนยังไม่จบ
    $users = @(Get-Users)
    $hit = @($users | Where-Object { $u = $_; @($Rels | Where-Object { Test-Path -LiteralPath "$($u.Path)\$_" }).Count -or @(Get-Run $u).Count -or @(Get-Uninst $u).Count })
    if (@('Program Files\Kingsoft', 'Program Files (x86)\Kingsoft' | Where-Object { Test-Path -LiteralPath "$Base\$_" }).Count) { Write-Result 'hold=machine'; exit 2 }
    if (-not $hit -and -not @(Get-Tasks).Count -and -not (Test-Path -LiteralPath $open)) { Write-Result 'not-found'; exit 0 }
    if (-not (Test-Word)) { Write-Result 'hold=no-office'; exit 2 }
    $ed = @(Get-Editor).Count
    if ($ed) { Write-Result "hold=inuse=$ed"; exit 2 }
    $live = @($hit | Where-Object { Test-Path -LiteralPath "$($_.Reg)\Software" })
    $nohive = $hit.Count - $live.Count
    if ($hit -and -not $live) { Write-Result "wait nohive=$nohive"; exit 2 }

    $Bck = Join-Path $top (Get-Date).ToString('yyyyMMdd-HHmmss-fff', [Globalization.CultureInfo]::InvariantCulture)
    $null = New-Item -ItemType Directory -Path $Bck -Force
    Set-Content -LiteralPath $open -Encoding ascii -Value '-'

    # ตัวเปิดเองก่อน process ไม่งั้นถูกเปิดกลับ
    foreach ($t in Get-Tasks) {
        Step {
            $script:Seq++
            Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath | Set-Content -LiteralPath "$Bck\task-$($script:Seq).xml" -Encoding UTF8
            Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Confirm:$false
            $c.task++
        }
    }
    foreach ($u in $live) {
        foreach ($v in @(Get-Run $u)) { Step { Remove-Val "$($u.Reg)\$Cv\Run" $v; $c.run++ } }
        Step { Clear-Classes $u }
    }
    for ($i = 0; $i -lt 6 -and ($p = Get-Proc); $i++) {
        $p | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        Start-Sleep -Seconds 2
    }
    $moved = @(); $cloud = 0
    foreach ($u in $live) {
        foreach ($r in $LnkDirs) { Step { Move-Lnks $u.Path $r } }
        foreach ($r in $Rels) {
            $d = "$($u.Path)\$r"
            if (-not (Test-Path -LiteralPath $d)) { continue }
            if (-not (Test-PlainPath $u.Path $r)) { $c.skip++; continue }
            $ok = $false
            for ($i = 0; $i -lt 3 -and -not $ok; $i++) { try { $moved += Move-Item2 $d 'dir' $true; $c.dir++; $ok = $true } catch { Start-Sleep -Seconds 2 } }
            if (-not $ok) { $c.skip++ }
        }
        # รายการใน Programs หายเมื่อโปรแกรมหายจริงเท่านั้น : ย้ายไม่ได้ = ให้ inventory ยังเห็นว่า WPS อยู่
        if (-not (Test-Path -LiteralPath "$($u.Path)\$($Rels[0])")) {
            foreach ($k in Get-Uninst $u) { Step { Remove-Key "Registry::$($k.Name)" '' } }
            Step { Remove-Key "$($u.Reg)\Software\Kingsoft" '' }
        }
        $cloud += @(Get-ChildItem -LiteralPath "$($u.Path)\WPS Cloud Files" -Recurse -File -Force -ErrorAction SilentlyContinue).Count
    }
    foreach ($r in 'ProgramData\Microsoft\Windows\Start Menu\Programs', 'Users\Public\Desktop') { Step { Move-Lnks $Base $r } }

    $left = @(Get-Proc).Count + @(Get-Tasks).Count
    foreach ($u in $live) { $left += @(Get-Run $u).Count + @(Get-Uninst $u).Count + @($Rels | Where-Object { Test-Path -LiteralPath "$($u.Path)\$_" }).Count }
    $lm = if ($TestReg) { "$TestReg\LM" } else { 'Registry::HKEY_LOCAL_MACHINE' }
    $word = if ("$(Get-Def "$lm\Software\Classes\.docx")" -match '^Word\.' -and -not @($live | Where-Object { Get-Def "$($_.Cls)\.docx" }).Count) { 'y' } else { 'n' }
    $clean = -not ($left -or $nohive -or $c.fail -or $c.skip)
    if ($clean) { Remove-Item -LiteralPath $open -Force }
    # เขียนผลก่อนวัดขนาด: วัดช้าแค่ไหนผลการถอนก็ไม่หาย
    foreach ($m in [pscustomobject]@{ Doc = '?'; Mb = '?' }, $null) {
        if (-not $m) { $m = Measure-Dirs $moved }
        Write-Result ('dir={0} run={1} task={2} cls={3} ext={4} lnk={5} mb={6} doc={7} cloud={8} word={9} soft={10} skip={11} fail={12} nohive={13} left={14}' -f $c.dir, $c.run, $c.task, $c.cls, $c.ext, $c.lnk, $m.Mb, $m.Doc, $cloud, $word, $c.soft, $c.skip, $c.fail, $nohive, $left)
    }
    if ($clean) { exit 0 }
    exit 2
} catch {
    Write-Result "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
