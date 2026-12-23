<#
ส่วนขยาย browser ที่อยู่ในรายชื่อมัลแวร์ (เคส 2026-12-23-stegoad-extension): เก็บหลักฐานก่อนถอด (อ่านอย่างเดียว)
ผล 1 บรรทัด ASCII ขึ้นการ์ด act[stg1 ...] ; ต่อ profile ที่มี: <ng|cm>=<edge|chrome>/v<รุ่น>/<วันติดตั้ง yyMMdd>/<on|off|?><b ถ้า browser บล็อกเอง>
  ng = nipggf... (StegoAd ตามรายงาน Microsoft) ; cm = cmedhi... (Island: ฝัง script จากระยะไกลได้ ยังไม่พบการใช้จริง)
  key = จำนวนไฟล์ Local Storage ที่มีชื่อ key ของ StegoAd: p รหัสที่ดัก (extCacheFunc) / f ตัวอื่นของชุดเดียวกัน (dipFlgDev, exgeo) / n ไฟล์ที่อ่านได้ / x อ่านไม่ได้
  key p0 ไม่ได้แปลว่าไม่เคยถูกดัก (ไฟล์บีบอัด / ถูกล้างแล้ว) ; p มากกว่า 0 = เปลี่ยนรหัส Google ทันที
ไม่พิมพ์ชื่อผู้ใช้ / ชื่อ profile / path / ค่าใด ๆ ใน Local Storage
#>
param([string]$ResultPath, [string]$BackupDir, [string]$Root = '', [int]$MaxSec = 150)
$ErrorActionPreference = 'Stop'
$Inv = [Globalization.CultureInfo]::InvariantCulture
$Base = if ($Root) { $Root } else { "$env:SystemDrive\" }
$Clock = [Diagnostics.Stopwatch]::StartNew()
$Ids = [ordered]@{ ng = 'nipggfgilmoiofmnkbeabghbcaohmjih'; cm = 'cmedhionkhpnakcndndgjdbohmhepckk' }
$Browsers = [ordered]@{ edge = 'Microsoft\Edge'; chrome = 'Google\Chrome' }
$Latin = [Text.Encoding]::GetEncoding(28591)
# leveldb เก็บ key เป็น latin1 หรือ UTF-16 -> ยอมให้มี \0 คั่น
function Get-Rx([string[]]$Words) { ($Words | ForEach-Object { ($_.ToCharArray() | ForEach-Object { [regex]::Escape($_) }) -join '\x00?' }) -join '|' }
$RxPass = Get-Rx 'extCacheFunc'
$RxOther = Get-Rx 'dipFlgDev', 'exgeo'

function Read-Shared([string]$Path) {
    # browser เปิดไฟล์ค้างอยู่ -> ขอแบบแชร์ทุกอย่าง
    $fs = New-Object IO.FileStream($Path, 'Open', 'Read', ([IO.FileShare]'ReadWrite, Delete'))
    try {
        $b = New-Object byte[] ([Math]::Min($fs.Length, 32MB)); $n = 0
        while ($n -lt $b.Length) { $r = $fs.Read($b, $n, $b.Length - $n); if ($r -le 0) { break }; $n += $r }
        $Latin.GetString($b, 0, $n)
    } finally { $fs.Dispose() }
}
# สถานะอยู่ใน Preferences / Secure Preferences ; ตัดเฉพาะก้อนของ id นี้ (ไฟล์มีข้อมูลผู้ใช้ ไม่ parse ทั้งไฟล์)
function Get-State([string]$ProfileDir, [string]$Id) {
    $on = '?'; $blk = ''
    foreach ($n in 'Secure Preferences', 'Preferences') {
        $f = Join-Path $ProfileDir $n
        if (-not (Test-Path -LiteralPath $f)) { continue }
        try { $t = Read-Shared $f } catch { continue }
        $i = $t.IndexOf("`"$Id`":{")
        while ($i -ge 0) {
            $d = 0; $j = $i + $Id.Length + 3; $q = $false
            for ($k = $j; $k -lt $t.Length -and $k -lt $j + 400000; $k++) {
                $c = $t[$k]
                if ($q) { if ($c -eq '\') { $k++ } elseif ($c -eq '"') { $q = $false }; continue }
                if ($c -eq '"') { $q = $true } elseif ($c -eq '{') { $d++ } elseif ($c -eq '}') { $d--; if ($d -eq 0) { break } }
            }
            $node = $t.Substring($j, [Math]::Min($k, $t.Length - 1) - $j + 1)
            if ($node -match '"disable_reasons":(\[[^\]]*\]|\d+)') { $on = if ($Matches[1] -in '[]', '0') { 'on' } else { 'off' } }
            elseif ($node -match '"state":(\d)') { $on = if ($Matches[1] -eq '1') { 'on' } else { 'off' } }
            elseif ($on -eq '?' -and $node -match '"manifest"|"path"') { $on = 'on' }
            if ($node -match '"(?:blacklist|blocklist)(?:_state)?":(?:true|[1-9])|"omaha_blocklist_state":[1-9]') { $blk = 'b' }
            $i = $t.IndexOf("`"$Id`":{", $k)
        }
    }
    "$on$blk"
}

try {
    $out = New-Object System.Collections.Generic.List[string]
    $p = 0; $o = 0; $n = 0; $x = 0; $cut = ''
    foreach ($b in $Browsers.Keys) {
        foreach ($prof in @(Get-ChildItem -Path (Join-Path $Base "Users\*\AppData\Local\$($Browsers[$b])\User Data\*") -Directory -ErrorAction SilentlyContinue)) {
            $has = $false
            foreach ($t in $Ids.Keys) {
                $e = Join-Path $prof.FullName "Extensions\$($Ids[$t])"
                if (-not (Test-Path -LiteralPath $e)) { continue }
                $has = $true
                $v = @(Get-ChildItem -LiteralPath $e -Directory | Sort-Object CreationTime | Select-Object -Last 1)
                $ver = if ($v) { $v[0].Name -replace '_.*$', '' -replace '[^0-9.]', '' } else { '-' }
                $out.Add("$t=$b/v$ver/$((Get-Item -LiteralPath $e).CreationTime.ToString('yyMMdd', $Inv))/$(Get-State $prof.FullName $Ids[$t])")
            }
            if (-not $has) { continue }
            foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $prof.FullName 'Local Storage\leveldb') -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.ldb', '.log' })) {
                if ($Clock.Elapsed.TotalSeconds -gt $MaxSec) { $cut = '+'; break }
                try { $s = Read-Shared $f.FullName } catch { $x++; continue }
                $n++
                if ([regex]::IsMatch($s, $RxPass)) { $p++ }
                if ([regex]::IsMatch($s, $RxOther)) { $o++ }
            }
        }
    }
    $txt = if ($out.Count) { (($out | Select-Object -First 5) -join ' ') + $(if ($out.Count -gt 5) { " more$($out.Count - 5)" }) + " key=p$p/f$o/n$n$cut/x$x" } else { 'none' }
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $txt
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
