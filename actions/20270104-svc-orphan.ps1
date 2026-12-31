<#
ลบรายการ service ที่ค้างอยู่โดยไม่มีตัวไฟล์ (user อนุมัติ 31 ธ.ค. 69) + อ่านค่าที่ตั้งให้ Defender ข้ามการสแกน (อ่านอย่างเดียว ไม่ถอด)
- ลบเฉพาะเมื่อครบทุกข้อ: ชื่อตรง , path ตรงทั้งเส้น , service หยุดอยู่ , ไม่มีตัวไฟล์ ; ตัว update ของ Google จริงอยู่ใน Program Files ไม่ถูกแตะ
- hold (exit 2) = ไม่ลบ: path=other ชื่อตรงแต่ path ไม่ใช่ , state=... ยังทำงาน , file=<sha256> ตัวไฟล์กลับมา = ต้องสืบต่อก่อน
ย้อนกลับ: reg import svcoff\reg.reg แล้ว Restart
ผล: svc=<removed|none|hold..> x=<โฟลเดอร์ที่ถูกข้าม เฉพาะไดรฟ์ / โฟลเดอร์ระบบ ; +N = path อื่น ดูใน svcoff\exclusions.txt> xp/xe = จำนวน process / นามสกุล
     pol=<จำนวนที่ตั้งผ่าน policy> rt=<ป้องกันทันที 1/0> sig=<อายุฐานข้อมูลไวรัส วัน> full=<วันที่สแกนเต็มล่าสุด> exe=<ไฟล์โปรแกรมในโฟลเดอร์เดียวกัน>
#>
param([string]$ResultPath, [string]$BackupDir, [string]$TestRoot, [string]$TestReg)
$ErrorActionPreference = 'Stop'
$Name = 'GoogleUpdate'
$Rel = 'Windows\System32\Microsoft'
$Base = if ($TestRoot) { $TestRoot } else { $env:SystemDrive }
$Lm = if ($TestReg) { "$TestReg\LM" } else { 'Registry::HKEY_LOCAL_MACHINE' }
$Key = "$Lm\SYSTEM\CurrentControlSet\Services\$Name"
$File = "$Base\$Rel\GoogleUpdate.exe"

function Get-State {
    if ($TestRoot) { return "$(Get-Content -LiteralPath "$TestRoot\state.txt" -ErrorAction SilentlyContinue)" }
    "$((Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop).State)"
}
function Remove-Svc {
    if ($TestRoot) { Remove-Item -LiteralPath $Key -Recurse -Force; return 0 }
    $null = & "$env:SystemRoot\System32\sc.exe" delete $Name
    $LASTEXITCODE
}
function Get-Mp {
    if ($TestRoot) { return $null }
    try { Get-MpComputerStatus -ErrorAction Stop } catch { $null }
}
function Get-Names([string]$K) { $i = Get-Item -LiteralPath $K -ErrorAction SilentlyContinue; if ($i) { @($i.GetValueNames() | Where-Object { $_ }) } }
function Write-Result([string]$Text) { Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $Text }

try {
    $Bck = Join-Path $BackupDir 'svcoff'
    $null = New-Item -ItemType Directory -Path $Bck -Force
    $rc = 0
    $k = Get-Item -LiteralPath $Key -ErrorAction SilentlyContinue
    if (-not $k) { $svc = if (Test-Path -LiteralPath "$Bck\reg.reg") { 'removed-before' } else { 'none' } }
    else {
        $img = [Environment]::ExpandEnvironmentVariables("$($k.GetValue('ImagePath', '', 'DoNotExpandEnvironmentNames'))")
        $state = Get-State
        if ($img -notmatch '^\s*"?(\\\?\?\\)?[A-Za-z]:\\Windows\\System32\\Microsoft\\GoogleUpdate\.exe"?(\s|$)') { $svc = 'hold path=other'; $rc = 2 }
        elseif ($state -ne 'Stopped') { $svc = "hold state=$state"; $rc = 2 }
        elseif (Test-Path -LiteralPath $File) { $svc = "hold file=$((Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash)"; $rc = 2 }
        else {
            $null = & "$env:SystemRoot\System32\reg.exe" export ($Key -replace '^Registry::', '') "$Bck\reg.reg" /y
            if ($LASTEXITCODE) { throw 'reg-export' }
            $d = Remove-Svc
            # 1072 = รอลบ : หายหลัง Restart
            if ($d -eq 1072) { $svc = 'marked-restart'; $rc = 2 } elseif ($d -or (Test-Path -LiteralPath $Key)) { $svc = "fail-$d"; $rc = 2 } else { $svc = 'removed' }
        }
    }
    # exe= : ไฟล์โปรแกรมวางตรง ๆ ในโฟลเดอร์นี้ไม่ใช่ของ Windows ปกติ
    $exe = @(Get-ChildItem -LiteralPath "$Base\$Rel" -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(exe|dll|sys|bat|ps1|vbs)$' })
    $wd = "$Lm\SOFTWARE\Microsoft\Windows Defender\Exclusions"
    $po = "$Lm\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions"
    $paths = @(Get-Names "$wd\Paths") + @(Get-Names "$po\Paths")
    $xp = @(Get-Names "$wd\Processes") + @(Get-Names "$po\Processes"); $xe = @(Get-Names "$wd\Extensions") + @(Get-Names "$po\Extensions")
    $pol = @(Get-Names "$po\Paths").Count + @(Get-Names "$po\Processes").Count + @(Get-Names "$po\Extensions").Count
    Set-Content -LiteralPath "$Bck\exclusions.txt" -Encoding UTF8 -Value (@($paths | ForEach-Object { "path`t$_" }) + @($xp | ForEach-Object { "process`t$_" }) + @($xe | ForEach-Object { "ext`t$_" }) + @($exe | ForEach-Object { "file`t$($_.Name)`t$($_.Length)`t$((Get-FileHash -LiteralPath $_.FullName).Hash)" }))
    # path อื่นอาจมีชื่อผู้ใช้ ขึ้นการ์ดเป็นจำนวนเท่านั้น
    $known = @($paths | Where-Object { $_ -match '(?i)^[A-Z]:\\?$|^[A-Z]:\\(Windows(\\(Temp|System32|SysWOW64))?|ProgramData|Users|Program Files( \(x86\))?)\\?$' } | ForEach-Object { $_.TrimEnd('\') } | Sort-Object -Unique)
    $other = @($paths | Where-Object { $_.TrimEnd('\') -notin $known }).Count
    $x = @($known) + @(if ($other) { "+$other" })
    $mp = Get-Mp
    $rt = if ($mp) { [int][bool]$mp.RealTimeProtectionEnabled } else { '?' }
    $sig = if ($mp) { $mp.AntivirusSignatureAge } else { '?' }
    $full = if ($mp -and $mp.FullScanEndTime) { $mp.FullScanEndTime.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { 'never' }
    Write-Result ('svc={0} x={1} xp={2} xe={3} pol={4} rt={5} sig={6} full={7} exe={8}' -f $svc, $(if ($x) { $x -join ',' } else { 'none' }), $xp.Count, $xe.Count, $pol, $rt, $sig, $full, $exe.Count)
    exit $rc
} catch {
    Write-Result "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
