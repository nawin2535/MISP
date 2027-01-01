<#
อ่านอย่างเดียว: Chrome / Edge ที่สั่งอัปเดตทุกวันได้ exit0 แต่รุ่นไม่ขยับเป็นเดือน ติดอะไร ก่อนเลือกทางแก้
ผล: up = วันที่เปิดเครื่องต่อเนื่อง , fr = พื้นที่ว่าง GB , px = ตั้ง proxy ของระบบ (1/0) ; แล้วแยกตัว c = Chrome , e = Edge
     cv = รุ่นที่ใช้/รุ่นที่รอปิดโปรแกรม/จำนวนโปรเซส:เปิดค้างกี่วัน , ci = ผลติดตั้งล่าสุด result/error/extra/จำนวนล้มซ้ำ ,
     cu = โฟลเดอร์รุ่นของ updater , ck = log ขยับล่าสุดกี่วัน/เช็คสำเร็จล่าสุดกี่วัน , ce = รหัส error ใน log x จำนวน , cw = จุดในโค้ดที่ log เตือน
ไม่พิมพ์ path / ชื่อผู้ใช้ / เนื้อ log
#>
param([string]$ResultPath, [string]$BackupDir, [string]$TestRoot, [string]$TestReg)
$ErrorActionPreference = 'Stop'
$Now = Get-Date
$P86 = if ($TestRoot) { "$TestRoot\x86" } else { ${env:ProgramFiles(x86)} }
$P64 = if ($TestRoot) { "$TestRoot\x64" } else { $env:ProgramFiles }
$PD = if ($TestRoot) { "$TestRoot\pd" } else { $env:ProgramData }
$Reg = if ($TestReg) { $TestReg } else { 'HKLM:\SOFTWARE\WOW6432Node' }

function Get-Ver([string]$F) { if (Test-Path -LiteralPath $F) { $v = "$((Get-Item -LiteralPath $F).VersionInfo.ProductVersion)" -replace '[^0-9.]'; if ($v) { $v } else { 'na' } } else { '-' } }
function Get-Tail([string]$F, $Enc) {   # updater เปิดไฟล์อยู่ได้ จึงต้องแชร์สิทธิ์เขียน ; อ่านแค่ท้ายไฟล์กันเครื่องช้า
    if (-not (Test-Path -LiteralPath $F)) { return '' }
    $s = New-Object IO.FileStream($F, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
    try {
        $n = [int][Math]::Min($s.Length, 2MB); $n -= $n % 2
        $null = $s.Seek(($s.Length - $n) - (($s.Length - $n) % 2), [IO.SeekOrigin]::Begin)
        $b = New-Object byte[] $n; $got = 0
        while ($got -lt $n) { $r = $s.Read($b, $got, $n - $got); if ($r -le 0) { break }; $got += $r }
        $Enc.GetString($b, 0, $got)
    } finally { $s.Dispose() }
}
function Get-Top($Vals, [int]$Max) { $t = @($Vals | Group-Object | Sort-Object Count -Descending | Select-Object -First $Max | ForEach-Object { "$($_.Name)x$($_.Count)" }) -join '+'; if ($t) { $t } else { '-' } }
function Get-Age([string]$F) { if (Test-Path -LiteralPath $F) { [int][Math]::Floor(($Now - (Get-Item -LiteralPath $F).LastWriteTime).TotalDays) } else { '-' } }
function Get-Running([string]$Name) {
    $all = @(Get-Process -Name $Name -ErrorAction SilentlyContinue)
    $st = @($all | ForEach-Object { try { $_.StartTime } catch { } } | Sort-Object)
    "$($all.Count):$(if ($st) { [int][Math]::Floor(($Now - $st[0]).TotalDays) } else { '-' })"
}
function Get-One($B) {
    $k = $B.K
    $exe = @($B.Exe | Where-Object { Test-Path -LiteralPath $_ }) | Select-Object -First 1
    if (-not $exe) { return "${k}v=none" }
    $new = Get-Ver (Join-Path (Split-Path $exe) ('new_' + (Split-Path $exe -Leaf)))
    $i = Get-ItemProperty -LiteralPath "$Reg\$($B.Cs)" -ErrorAction SilentlyContinue
    $ci = @('LastInstallerResult', 'LastInstallerError', 'LastInstallerExtraCode1', 'InstallerRepeatedFailureCount' | ForEach-Object { $x = "$($i.$_)" -replace '[^0-9-]'; if ($x) { $x } else { '-' } }) -join '/'
    $ok = '-'; $n = 0L
    if ([int64]::TryParse("$($i.LastCheckSuccess)", [ref]$n) -and $n -gt 0) { $ok = [int][Math]::Floor(($Now.ToUniversalTime() - ([datetime]'1970-01-01').AddSeconds($n)).TotalDays) }
    $dirs = @(Get-ChildItem -LiteralPath $B.Up -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^\d+(\.\d+){3}$' } | Sort-Object { [version]$_.Name } | Select-Object -Last 3 | ForEach-Object { $_.Name }) -join '&'
    $t = @($B.Log | ForEach-Object { Get-Tail $_ $B.Enc }) -join "`n"
    if ($k -eq 'c') {
        $e = @([regex]::Matches($t, '"(errorcode|extracode1|eventresult)":(-?\d+)') | Where-Object { $_.Groups[1].Value -ne 'eventresult' -and $_.Groups[2].Value -ne '0' } | ForEach-Object { $_.Groups[1].Value.Substring(0, 2) + $_.Groups[2].Value })
        $e += @([regex]::Matches($t, '"status":"(error-[A-Za-z]{1,20}|noupdate)') | ForEach-Object { $_.Groups[1].Value })
        $w = @([regex]::Matches($t, '(?m)^\[[^\]\r\n]*:(?:ERROR|WARNING|FATAL):(?:[^\]\r\n]*[\\/])?([a-z0-9_]{1,40})\.(?:cc|h):(\d+)\]') | ForEach-Object { "$($_.Groups[1].Value).$($_.Groups[2].Value)" })
    } else {
        $e = @([regex]::Matches($t, '(?i)\[0x([89a-f][0-9a-f]{7})\]') | ForEach-Object { $_.Groups[1].Value.ToLower() } | Where-Object { $_ -ne '80070002' })
        $w = @([regex]::Matches($t, '(?i)\[(?:[A-Za-z:]*::)?([A-Za-z]{3,40}) (?:failed|error)[^\]\r\n]*\]\[0x[89a-f]') | ForEach-Object { $_.Groups[1].Value })
    }
    "${k}v=$(Get-Ver $exe)/$new/$(if ($TestRoot) { '0:-' } else { Get-Running $B.Proc }) ${k}i=$ci ${k}u=$(if ($dirs) { $dirs } else { 'none' }) ${k}k=$(Get-Age $B.Log[-1])/$ok ${k}e=$(Get-Top $e 5) ${k}w=$(Get-Top $w 3)"
}
$Set = @(
    @{ K = 'c'; Proc = 'chrome'; Exe = @("$P64\Google\Chrome\Application\chrome.exe", "$P86\Google\Chrome\Application\chrome.exe"); Cs = 'Google\Update\ClientState\{8A69D345-D564-463C-AFF1-A69D9E530F96}'
       Up = "$P86\Google\GoogleUpdater"; Log = @("$P86\Google\GoogleUpdater\updater.log.old", "$P86\Google\GoogleUpdater\updater.log"); Enc = [Text.Encoding]::ASCII }
    @{ K = 'e'; Proc = 'msedge'; Exe = @("$P86\Microsoft\Edge\Application\msedge.exe", "$P64\Microsoft\Edge\Application\msedge.exe"); Cs = 'Microsoft\EdgeUpdate\ClientState\{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}'
       Up = "$P86\Microsoft\EdgeUpdate"; Log = @("$PD\Microsoft\EdgeUpdate\Log\MicrosoftEdgeUpdate.log"); Enc = [Text.Encoding]::Unicode }
)
try {
    $up = [int][Math]::Floor(($Now - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalDays)
    $fr = [int]((Get-PSDrive $env:SystemDrive.TrimEnd(':')).Free / 1GB)
    $w = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' -ErrorAction SilentlyContinue).WinHttpSettings
    $px = if ($w -and $w.Length -gt 8 -and ($w[8] -band 2)) { 1 } else { 0 }
    $o = @($Set | ForEach-Object { $one = $_; try { Get-One $one } catch { "$($one.K)v=na:line$($_.InvocationInfo.ScriptLineNumber)" } }) -join ' '
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "up=$up fr=$fr px=$px $o"
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
