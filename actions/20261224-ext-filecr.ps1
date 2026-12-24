<#
บล็อกส่วนขยาย browser ชุด FileCR (เคส 2026-12-24-filecr-crx-launcher) เฉพาะเครื่องที่พบ ; user อนุมัติ 24 ธ.ค. 69
ผล 1 บรรทัด ASCII: <fix|undo> edge=<+เพิ่ม/รวม> chrome=<+เพิ่ม/รวม> | <wc|ce|cl>=<browser>/v<รุ่น>/<วันติดตั้ง yyMMdd>/<on|off|?> ; none = ไม่พบแล้ว
  wc = WebCRX, ce = CRX Emulator, cl = CRXLauncher ; รอบแรกมักยัง on (browser อ่านนโยบายใหม่ทีหลัง) รอบถัดไปต้อง off
เก็บสำเนาโค้ดส่วนขยายลง BackupDir ก่อนบล็อก (โค้ดอย่างเดียว ไม่แตะข้อมูลผู้ใช้) ; ไม่พิมพ์ชื่อผู้ใช้ / profile / path
undo = เปลี่ยน $Mode เป็น 'undo' : ลบเฉพาะเลขที่เราใส่ (จดใน BackupDir)
#>
param([string]$ResultPath, [string]$BackupDir, [string]$Policy = 'HKLM:\SOFTWARE\Policies', [string]$Root = '')
$ErrorActionPreference = 'Stop'
$Mode = 'fix'
$Inv = [Globalization.CultureInfo]::InvariantCulture
$Base = if ($Root) { $Root } else { "$env:SystemDrive\" }
$Latin = [Text.Encoding]::GetEncoding(28591)
$Ids = [ordered]@{ wc = 'ddgilliopjknmglnpkegbjpoilgachlm'; ce = 'bekkpoinfafbjglppgdobfdeckghdhlo'; cl = 'kiilhncajadbgbmdbdcopdpnmdhlbdle' }
$Browsers = [ordered]@{ edge = 'Microsoft\Edge'; chrome = 'Google\Chrome' }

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
    $seen = New-Object System.Collections.Generic.List[string]; $cp = 0
    foreach ($b in $Browsers.Keys) {
        $pn = 0
        foreach ($prof in @(Get-ChildItem -Path (Join-Path $Base "Users\*\AppData\Local\$($Browsers[$b])\User Data\*") -Directory -ErrorAction SilentlyContinue)) {
            $pn++
            foreach ($t in $Ids.Keys) {
                $e = Join-Path $prof.FullName "Extensions\$($Ids[$t])"
                if (-not (Test-Path -LiteralPath $e)) { continue }
                $v = @(Get-ChildItem -LiteralPath $e -Directory | Sort-Object CreationTime | Select-Object -Last 1)
                $ver = if ($v) { $v[0].Name -replace '_.*$', '' -replace '[^0-9.]', '' } else { '-' }
                $seen.Add("$t=$b/v$ver/$((Get-Item -LiteralPath $e).CreationTime.ToString('yyMMdd', $Inv))/$(Get-State $prof.FullName $Ids[$t])")
                $keep = Join-Path $BackupDir "ext-$b-$pn-$t"
                if ($Mode -eq 'fix' -and -not (Test-Path -LiteralPath $keep)) {
                    # antivirus อาจขวางการอ่าน / สำเนา : ต้องยังบล็อกต่อ แค่รายงาน cpfail
                    try { Copy-Item -LiteralPath $e -Destination $keep -Recurse } catch { $cp++ }
                }
            }
        }
    }
    $out = New-Object System.Collections.Generic.List[string]
    $out.Add($Mode); $bad = 0
    foreach ($b in $Browsers.Keys) {
        $k = "$Policy\$($Browsers[$b])\ExtensionInstallBlocklist"; $log = Join-Path $BackupDir "ext-filecr-$b.txt"
        if ($Mode -eq 'undo') {
            $n = 0
            if ((Test-Path -LiteralPath $log) -and (Test-Path -LiteralPath $k)) {
                foreach ($line in @(Get-Content -LiteralPath $log)) {
                    $name, $id = $line -split '='
                    if ((Get-ItemProperty -LiteralPath $k).$name -eq $id) { Remove-ItemProperty -LiteralPath $k -Name $name; $n++ }
                }
            }
            $out.Add("$b=-$n"); continue
        }
        if (-not (Test-Path -LiteralPath $k)) { $null = New-Item -Path $k -Force }
        $item = Get-Item -LiteralPath $k; $have = @(); $max = 0; $add = 0
        foreach ($n in $item.GetValueNames()) {
            $have += "$($item.GetValue($n))"
            if ($n -match '^\d+$' -and [int]$n -gt $max) { $max = [int]$n }
        }
        foreach ($id in $Ids.Values) {
            if ($id -in $have) { continue }
            $max++; $add++
            Add-Content -LiteralPath $log -Encoding ascii -Value "$max=$id"
            $null = New-ItemProperty -LiteralPath $k -Name "$max" -Value $id -PropertyType String -Force
        }
        $item = Get-Item -LiteralPath $k
        $now = @($item.GetValueNames() | ForEach-Object { "$($item.GetValue($_))" })
        if (@($Ids.Values | Where-Object { $_ -notin $now }).Count) { $bad++ }
        $out.Add("$b=+$add/$($Ids.Count)")
    }
    $s = if ($seen.Count) { (@($seen) | Select-Object -First 5) -join ' ' } else { 'none' }
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "$($out -join ' ') | $s$(if ($cp) { " cpfail=$cp" })"
    if ($bad) { exit 2 }
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
