<#
โปรแกรมรีโมตที่ไม่ใช่ VNC ของเรา: เครื่องนี้มีคนใช้จริงไหม (อ่านอย่างเดียว ไม่ปิด / ไม่ถอนอะไร ; user สั่ง 23 ธ.ค. 69)
ผล 1 บรรทัด ASCII ขึ้นการ์ด act[rmt1 ...] ; ต่อโปรแกรม:
  <ชื่อ>=<svc>/in<จำนวนครั้งที่มีคนต่อเข้าใน 90 วัน>:<วันล่าสุด yyMMdd>/run<วันล่าสุดที่เปิดหน้าโปรแกรม yyMMdd>
  svc: R = service รัน, S = หยุด, D = ถูกปิดไว้, - = ไม่มี ; in? = โปรแกรมนี้ไม่มี log การต่อเข้าให้อ่าน ; run- = ไม่มีหลักฐานว่าเคยเปิด
ไม่พิมพ์หมายเลขเครื่องปลายทาง / ชื่อผู้ใช้ / path
#>
param([string]$ResultPath, [string]$BackupDir, [string]$Root = '', [datetime]$Now = (Get-Date))
$ErrorActionPreference = 'Stop'
$Inv = [Globalization.CultureInfo]::InvariantCulture
$Since = $Now.AddDays(-90)
# Root = โฟลเดอร์จำลองของ test ; ใช้จริง = ไดรฟ์ระบบ
$Base = if ($Root) { $Root } else { "$env:SystemDrive\" }

function Format-Day($D) { if ($D) { $D.ToString('yyMMdd', $Inv) } else { '-' } }

function Get-SvcState([string]$Name) {
    if ($Root) { return '-' }
    $s = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    if (-not $s) { return '-' }
    if ($s.State -eq 'Running') { return 'R' }
    if ($s.StartMode -eq 'Disabled') { 'D' } else { 'S' }
}

# วันที่ของการต่อเข้า จาก log ของโปรแกรม ; $null = ไม่มีไฟล์ log
function Get-Incoming([string[]]$Globs, [string]$Rx, [string]$Fmt) {
    $files = @($Globs | ForEach-Object { Get-ChildItem -Path (Join-Path $Base $_) -File -ErrorAction SilentlyContinue } | Sort-Object FullName -Unique)
    if (-not $files.Count) { return $null }
    $lines = 0
    $days = New-Object System.Collections.Generic.List[datetime]
    foreach ($f in $files) {
        foreach ($line in (Get-Content -LiteralPath $f.FullName -Tail 5000 -ErrorAction SilentlyContinue)) {
            if (-not "$line".Trim()) { continue }
            $lines++
            if ($line -notmatch $Rx) { continue }
            $d = [datetime]::MinValue
            if ([datetime]::TryParseExact($Matches[1], $Fmt, $Inv, 'None', [ref]$d)) {
                if ($d.Year -gt 2400) { $d = $d.AddYears(-543) }   # Windows ที่ตั้งปฏิทินไทยเขียนปี พ.ศ.
                $days.Add($d)
            }
        }
    }
    # มีบรรทัดแต่อ่านวันที่ไม่ได้เลย = ไม่รู้ ห้ามรายงานเป็น 0 ครั้ง
    if ($lines -and -not $days.Count) { return 'unread' }
    , $days.ToArray()
}

# Prefetch เขียนใหม่ทุกครั้งที่เปิดโปรแกรม ; exe ที่ service เปิดเองต้องไม่อยู่ในรายการ (จะดูเหมือนมีคนใช้ทุกวัน)
function Get-LastRun([string[]]$Exes) {
    $x = $Exes | ForEach-Object { Get-ChildItem -Path (Join-Path $Base "Windows\Prefetch\$_-*.pf") -File -ErrorAction SilentlyContinue }
    ($x | Sort-Object LastWriteTime | Select-Object -Last 1).LastWriteTime
}

$Tools = @(
    @{ Tag = 'ad'; Svc = 'AnyDesk'; Exe = @(); Rx = '^Incoming\s+(\d{4}-\d\d-\d\d),'; Fmt = 'yyyy-MM-dd'; Dir = 'Program Files*\AnyDesk'
       Log = @('ProgramData\AnyDesk\connection_trace.txt', 'Users\*\AppData\Roaming\AnyDesk\connection_trace.txt') }
    @{ Tag = 'tv'; Svc = 'TeamViewer'; Exe = @(); Rx = '\t(\d\d-\d\d-\d{4}) \d\d:\d\d:\d\d\t'; Fmt = 'dd-MM-yyyy'; Dir = 'Program Files*\TeamViewer'
       Log = @('Program Files*\TeamViewer\Connections_incoming.txt') }
    @{ Tag = 'uv'; Svc = 'UltraViewService'; Exe = @('ULTRAVIEWER_DESKTOP.EXE'); Dir = 'Program Files*\UltraViewer' }
    @{ Tag = 'td'; Svc = 'ToDesk_Service'; Exe = @(); Dir = 'Program Files*\ToDesk' }
    @{ Tag = 'rv'; Svc = 'RvControlSvc'; Exe = @('RVRVPNGUI.EXE'); Dir = 'Program Files*\Radmin VPN' }
    @{ Tag = 'hm'; Svc = 'Hamachi2Svc'; Exe = @('HAMACHI-2-UI.EXE'); Dir = 'Program Files*\LogMeIn Hamachi' }
    @{ Tag = 'cr'; Svc = 'chromoting'; Exe = @(); Dir = 'Program Files*\Google\Chrome Remote Desktop' }
)

try {
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($t in $Tools) {
        $svc = Get-SvcState $t.Svc
        $dir = @(Get-ChildItem -Path (Join-Path $Base $t.Dir) -ErrorAction SilentlyContinue).Count -gt 0
        if ($svc -eq '-' -and -not $dir) { continue }
        $in = 'in?'
        if ($t.Log) {
            $d = Get-Incoming $t.Log $t.Rx $t.Fmt
            if ($d -is [string]) { $in = 'in?' }
            elseif ($null -ne $d) {
                $r = @($d | Where-Object { $_ -ge $Since })
                $in = "in$($r.Count):$(Format-Day ($d | Sort-Object | Select-Object -Last 1))"
            } else { $in = 'in0:-' }
        }
        $run = if ($t.Exe.Count) { "/run$(Format-Day (Get-LastRun $t.Exe))" } else { '' }
        $out.Add("$($t.Tag)=$svc/$in$run")
    }
    $txt = if ($out.Count) { $out -join ' ' } else { 'none' }
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $txt
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
