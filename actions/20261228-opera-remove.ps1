<#
ถอน Opera / Opera GX ที่ลงรายผู้ใช้ (user สั่ง 25 ธ.ค. 69) ; ขั้นเดียวกับส่วน Opera ใน 360-pup-remove.ps1 (คู่มือหน้า 17) แต่ทำงานเป็น SYSTEM ได้
- ไม่รันตัวถอนของ Opera: อยู่ในโฟลเดอร์ที่ผู้ใช้เขียนได้ = ยกสิทธิ์เป็น SYSTEM ; ใช้ย้ายโฟลเดอร์เข้า BackupDir แทน (ย้อนได้)
- ไม่แตะ AppData\Roaming\Opera Software (bookmark / รหัสผ่านของผู้ใช้)
- มีหน้าเว็บเปิดอยู่ = เลื่อนไปรอบหน้า ไม่เกิน $MaxDefer ครั้ง แล้วถอน
#>
param([string]$ResultPath, [string]$BackupDir, [string]$TestRoot, [string]$TestReg)
$ErrorActionPreference = 'Stop'
$MaxDefer = 2
$Cv = 'Software\Microsoft\Windows\CurrentVersion'
$OperaPath = '(?i)\\AppData\\Local\\(Programs\\Opera( GX)?|Temp\\\.opera)\\'
$OperaDirs = 'AppData\Local\Programs\Opera', 'AppData\Local\Programs\Opera GX', 'AppData\Local\Temp\.opera'
$LnkDirs = 'Desktop', 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs', 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar'

function Get-Users {
    if ($TestRoot) { return [pscustomobject]@{ Path = $TestRoot; Reg = $TestReg; Cls = "$TestReg\_Classes"; Sid = 'test' } }
    Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special -and $_.LocalPath -and (Test-Path -LiteralPath $_.LocalPath) } | ForEach-Object {
        [pscustomobject]@{ Path = $_.LocalPath; Reg = "Registry::HKEY_USERS\$($_.SID)"; Cls = "Registry::HKEY_USERS\$($_.SID)_Classes"; Sid = $_.SID }
    }
}
function Get-OperaProc {
    @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -match $OperaPath -and (-not $TestRoot -or $_.ExecutablePath.StartsWith($TestRoot, 'OrdinalIgnoreCase')) })
}
function Get-OperaTask {
    @(Get-ScheduledTask | Where-Object {
        $x = "$(@($_.Actions | ForEach-Object { $_.Execute }) -join '|')"
        if ($TestRoot) { $x.IndexOf($TestRoot, [StringComparison]::OrdinalIgnoreCase) -ge 0 } else { $x -match $OperaPath -or $_.TaskName -match '^Opera (GX )?scheduled' }
    })
}
function Get-OperaRun($U) {
    $k = Get-Item -LiteralPath "$($U.Reg)\$Cv\Run" -ErrorAction SilentlyContinue
    if ($k) { @($k.GetValueNames() | Where-Object { "$($k.GetValue($_))" -match $OperaPath }) }
}
# ชั้นใดชั้นหนึ่งใต้โปรไฟล์เป็น junction = ปลายทางอาจเป็นโฟลเดอร์ระบบ ห้ามย้ายด้วยสิทธิ์ SYSTEM
function Test-PlainPath([string]$Root, [string]$Rel) {
    $p = $Root
    foreach ($s in $Rel.Split('\')) {
        $p = Join-Path $p $s
        if ((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    }
    $true
}
function Save-RemoveKey([string]$Key) {
    if (-not (Test-Path -LiteralPath $Key)) { return }
    $script:N++
    $null = & "$env:SystemRoot\System32\reg.exe" export ($Key -replace '^Registry::', '') "$Bck\reg-$($script:N).reg" /y
    if ($LASTEXITCODE) { throw 'reg-export' }
    Remove-Item -LiteralPath $Key -Recurse -Force
}
function Format-Day($D) { if ($D) { $D.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { '?' } }

# ร่องรอยที่มา: วันที่ลง / ใช้ล่าสุด / browser หลัก / แคมเปญในไฟล์ของตัวติดตั้ง / โดเมนที่โหลดตัวติดตั้ง (ไม่มีชื่อผู้ใช้หรือ URL เต็ม)
function Get-Origin($U) {
    $dir = Join-Path $U.Path 'AppData\Local\Programs\Opera'
    $made = (Get-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue).CreationTime
    $hist = @(Get-ChildItem -Path (Join-Path $U.Path 'AppData\Roaming\Opera Software\*\History'), (Join-Path $U.Path 'AppData\Roaming\Opera Software\*\Default\History') -Force -ErrorAction SilentlyContinue | Sort-Object LastWriteTime)
    $used = if ($hist) { $hist[-1].LastWriteTime }
    $def = (Get-ItemProperty -LiteralPath "$($U.Reg)\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice" -ErrorAction SilentlyContinue).ProgId
    $utm = @(Get-ChildItem -LiteralPath $dir -Filter '*.json' -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 1MB -and $_.Name -match '^install' } | ForEach-Object {
        [regex]::Matches([IO.File]::ReadAllText($_.FullName), '(?i)utm_(?:source|campaign|medium)(?:=|%3D|"\s*:\s*")([A-Za-z0-9_.-]{1,24})') | ForEach-Object { $_.Groups[1].Value }
    } | Select-Object -Unique -First 3) -join '/'
    $src = @(Get-ChildItem -Path (Join-Path $U.Path 'Downloads\Opera*Setup*.exe') -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $z = Get-Content -LiteralPath $_.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue
        if ("$z" -match '(?:Referrer|Host)Url=https?://([A-Za-z0-9.-]{1,40})') { $Matches[1] } else { 'nozone' }
    } | Select-Object -Unique -First 2) -join '/'
    'made={0} used={1} def={2} utm={3} dl={4}' -f (Format-Day $made), (Format-Day $used), $(if ("$def" -match '^Opera') { 'y' } else { 'n' }), $(if ($utm) { $utm } else { '-' }), $(if ($src) { $src } else { '-' })
}

function Write-Result([string]$Text) { Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $Text }

try {
    $Bck = Join-Path $BackupDir 'opera'
    $null = New-Item -ItemType Directory -Path $Bck -Force
    $script:N = @(Get-ChildItem -LiteralPath $Bck).Count
    $pend = Join-Path $Bck 'pending-sid.txt'      # โปรไฟล์ที่ย้ายโฟลเดอร์แล้วแต่ registry ยังไม่โหลด (ผู้ใช้ไม่ได้ login)
    $orgF = Join-Path $Bck 'origin.txt'
    $wait = @(if (Test-Path -LiteralPath $pend) { Get-Content -LiteralPath $pend })
    $hit = @(Get-Users | Where-Object { $u = $_; $u.Sid -in $wait -or @($OperaDirs | Where-Object { Test-Path -LiteralPath (Join-Path $u.Path $_) }) -or (Get-OperaRun $u) })
    if (-not $hit -and -not (Get-OperaTask)) { Write-Result 'not-found'; exit 0 }
    if (-not (Test-Path -LiteralPath $orgF)) { Set-Content -LiteralPath $orgF -Encoding ascii -Value (@($hit | ForEach-Object { Get-Origin $_ }) -join ' | ') }
    $org = "$(Get-Content -LiteralPath $orgF -TotalCount 1)"

    # Opera ที่เปิดเองตอน logon มีแค่ process หลัก / ส่วนขยาย ; renderer ปกติ = มีหน้าเว็บเปิดอยู่
    $defF = Join-Path $Bck 'defer.txt'
    $defer = if (Test-Path -LiteralPath $defF) { [int](Get-Content -LiteralPath $defF -TotalCount 1) } else { 0 }
    $tabs = @(Get-OperaProc | Where-Object { $_.CommandLine -match '--type=renderer' -and $_.CommandLine -notmatch '--extension-process' }).Count
    if ($tabs -and $defer -lt $MaxDefer) {
        Set-Content -LiteralPath $defF -Encoding ascii -Value ($defer + 1)
        Write-Result "inuse defer=$($defer + 1)/$MaxDefer $org"; exit 2
    }

    # autostart ก่อน process ไม่งั้น assistant เปิดกลับ
    $run = 0; $task = 0; $dirs = 0; $skip = 0; $nohive = @()
    foreach ($t in Get-OperaTask) {
        $script:N++; $task++
        Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath | Set-Content -LiteralPath "$Bck\task-$($script:N).xml" -Encoding UTF8
        Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Confirm:$false
    }
    foreach ($u in $hit) {
        if (-not (Test-Path -LiteralPath "$($u.Reg)\Software")) { $nohive += $u.Sid; continue }
        foreach ($v in Get-OperaRun $u) {
            $script:N++; $run++
            Set-Content -LiteralPath "$Bck\run-$($script:N).txt" -Encoding UTF8 -Value $v, (Get-Item -LiteralPath "$($u.Reg)\$Cv\Run").GetValue($v)
            Remove-ItemProperty -LiteralPath "$($u.Reg)\$Cv\Run" -Name $v -Force
        }
        # ลบ class ด้วย: เหลือไว้แล้ว Opera เป็น browser หลัก = คลิกลิงก์แล้ว error แทนที่ Windows จะให้เลือกใหม่
        $keys = @(Get-ChildItem -LiteralPath "$($u.Reg)\$Cv\Uninstall" -ErrorAction SilentlyContinue | Where-Object { "$($_.GetValue('UninstallString'))" -match $OperaPath })
        $keys += @(Get-ChildItem -LiteralPath "$($u.Reg)\Software\Clients\StartMenuInternet" -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^Opera' })
        $keys += @(Get-ChildItem -LiteralPath $u.Cls -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^Opera (Stable|GXStable)|^Opera(Stable|GXStable)' })
        $keys += @(Get-ChildItem -LiteralPath "$($u.Cls)\CLSID" -ErrorAction SilentlyContinue | Where-Object { $s = $_.OpenSubKey('LocalServer32'); $s -and "$($s.GetValue(''))" -match $OperaPath })
        foreach ($k in $keys) { Save-RemoveKey "Registry::$($k.Name)" }
    }
    for ($i = 0; $i -lt 5 -and ($p = Get-OperaProc); $i++) {
        $p | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        Start-Sleep -Seconds 2
    }
    foreach ($u in $hit) {
        foreach ($rel in $OperaDirs) {
            $d = Join-Path $u.Path $rel
            if (-not (Test-Path -LiteralPath $d)) { continue }
            if (-not (Test-PlainPath $u.Path $rel)) { $skip++; continue }
            $script:N++
            try { [IO.Directory]::Move($d, "$Bck\dir-$($script:N)"); $dirs++ } catch { $skip++ }
        }
        foreach ($rel in $LnkDirs) {
            if (-not (Test-Path -LiteralPath (Join-Path $u.Path $rel)) -or -not (Test-PlainPath $u.Path $rel)) { continue }
            foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $u.Path $rel) -Filter 'Opera*.lnk' -File -Force | Where-Object { $_.Name -match '^Opera( (GX|Browser|Stable|GX Browser))?( \(\d+\))?\.lnk$' })) { $script:N++; Move-Item -LiteralPath $f.FullName -Destination "$Bck\lnk-$($script:N).lnk" -Force }
        }
    }
    if ($nohive) { Set-Content -LiteralPath $pend -Encoding ascii -Value $nohive } else { Remove-Item -LiteralPath $pend -Force -ErrorAction SilentlyContinue }

    $left = @(Get-OperaProc).Count + @(Get-OperaTask).Count
    foreach ($u in $hit) { $left += @(Get-OperaRun $u).Count + @($OperaDirs | Where-Object { Test-Path -LiteralPath (Join-Path $u.Path $_) }).Count }
    Write-Result "removed dir=$dirs run=$run task=$task skip=$skip nohive=$($nohive.Count) left=$left $org"
    if ($left -or $nohive) { exit 2 }
    exit 0
} catch {
    Write-Result "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
