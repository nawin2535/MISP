<#
หาว่าโดเมนที่ FortiGate บล็อกฝังอยู่ตรงไหนของ browser (เคส 2026-12-28-fidonav-066) ; อ่านอย่างเดียว
ผล 1 บรรทัด ASCII ขึ้นการ์ด act[dom1 ...]: <chrome|edge>=<ที่พบ>[,<ที่พบ>] lnk=<จำนวน shortcut ที่มีโดเมน> ; ไม่พบ = none f<ไฟล์ที่อ่าน>/x<อ่านไม่ได้>
  start = หน้าเริ่มต้น / home = หน้าแรก / search = ตัวค้นหา / notify = การแจ้งเตือน / pref = ที่อื่นใน Preferences
  tabs = แท็บที่จำไว้ / top = ทางลัดในหน้าแท็บใหม่ / mark = bookmark / hist = ประวัติ
ไม่พิมพ์ชื่อผู้ใช้ / ชื่อ profile / path / URL อื่นใด ๆ
#>
param([string]$ResultPath, [string]$BackupDir, [string]$Root = '', [string]$Domain = 'fidonav.com', [int]$MaxSec = 120)
$ErrorActionPreference = 'Stop'
$Base = if ($Root) { $Root } else { "$env:SystemDrive\" }
$Clock = [Diagnostics.Stopwatch]::StartNew()
$Browsers = [ordered]@{ chrome = 'Google\Chrome'; edge = 'Microsoft\Edge' }
$Latin = [Text.Encoding]::GetEncoding(28591)
# ไฟล์แท็บ / shortcut เก็บเป็น UTF-16 ได้ -> ยอมให้มี \0 คั่น
$Rx = New-Object regex ((($Domain.ToCharArray() | ForEach-Object { [regex]::Escape([string]$_) }) -join '\x00?'), 'IgnoreCase')
$Files = [ordered]@{ 'Top Sites' = 'top'; 'Bookmarks' = 'mark'; 'History' = 'hist' }
$script:Read = 0; $script:Fail = 0

function Read-Shared([string]$Path) {
    # browser เปิดไฟล์ค้างอยู่ -> ขอแบบแชร์ทุกอย่าง
    $fs = New-Object IO.FileStream($Path, 'Open', 'Read', ([IO.FileShare]'ReadWrite, Delete'))
    try {
        $b = New-Object byte[] ([Math]::Min($fs.Length, 64MB)); $n = 0
        while ($n -lt $b.Length) { $r = $fs.Read($b, $n, $b.Length - $n); if ($r -le 0) { break }; $n += $r }
        $Latin.GetString($b, 0, $n)
    } finally { $fs.Dispose() }
}
function Get-Text([string]$Path) {
    if ($Clock.Elapsed.TotalSeconds -gt $MaxSec) { $script:Fail++; return '' }
    try { $t = Read-Shared $Path; $script:Read++; $t } catch { $script:Fail++; '' }
}
function Find-Pref([string]$Text, $Hit) {
    try { $j = $Text | ConvertFrom-Json } catch { [void]$Hit.Add('pref'); return }
    $n = $Hit.Count
    if ($Rx.IsMatch([string]($j.session.startup_urls -join ' '))) { [void]$Hit.Add('start') }
    if ($Rx.IsMatch([string]$j.homepage)) { [void]$Hit.Add('home') }
    if ($j.default_search_provider_data -and $Rx.IsMatch(($j.default_search_provider_data | ConvertTo-Json -Depth 6 -Compress))) { [void]$Hit.Add('search') }
    if ($j.profile.content_settings.exceptions.notifications -and $Rx.IsMatch(($j.profile.content_settings.exceptions.notifications | ConvertTo-Json -Depth 6 -Compress))) { [void]$Hit.Add('notify') }
    if ($Hit.Count -eq $n) { [void]$Hit.Add('pref') }
}

try {
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($b in $Browsers.Keys) {
        $hit = New-Object 'System.Collections.Generic.SortedSet[string]'
        foreach ($prof in @(Get-ChildItem -Path (Join-Path $Base "Users\*\AppData\Local\$($Browsers[$b])\User Data\*") -Directory -ErrorAction SilentlyContinue)) {
            foreach ($f in 'Preferences', 'Secure Preferences') {
                $p = Join-Path $prof.FullName $f
                if (-not (Test-Path -LiteralPath $p)) { continue }
                $t = Get-Text $p
                if ($Rx.IsMatch($t)) { Find-Pref $t $hit }
            }
            foreach ($f in $Files.Keys) {
                $p = Join-Path $prof.FullName $f
                if ((Test-Path -LiteralPath $p) -and $Rx.IsMatch((Get-Text $p))) { [void]$hit.Add($Files[$f]) }
            }
            foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $prof.FullName 'Sessions') -File -ErrorAction SilentlyContinue)) {
                if ($Rx.IsMatch((Get-Text $f.FullName))) { [void]$hit.Add('tabs') }
            }
        }
        if ($hit.Count) { $out.Add("$b=$($hit -join ',')") }
    }
    $lnk = 0
    foreach ($d in 'Users\*\Desktop', 'Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs', 'Users\*\AppData\Roaming\Microsoft\Internet Explorer\Quick Launch', 'ProgramData\Microsoft\Windows\Start Menu\Programs') {
        # แปลง * เป็นโฟลเดอร์จริงก่อน: PS 5.1 ใช้ * คู่ -Recurse แล้วไม่ลงไปครบ
        foreach ($dir in @(Resolve-Path -Path (Join-Path $Base $d) -ErrorAction SilentlyContinue)) {
            foreach ($f in @(Get-ChildItem -LiteralPath $dir.ProviderPath -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.lnk', '.url' })) {
                if ($Rx.IsMatch((Get-Text $f.FullName))) { $lnk++ }
            }
        }
    }
    if ($lnk) { $out.Add("lnk=$lnk") }
    $txt = "$(if ($out.Count) { $out -join ' ' } else { 'none' }) f$($script:Read)/x$($script:Fail)"
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $txt
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
