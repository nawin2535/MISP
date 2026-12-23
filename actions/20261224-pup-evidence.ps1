<#
โปรแกรมไม่พึงประสงค์ที่พบจาก inventory 23 ธ.ค. 69: เก็บหลักฐานก่อนถอน (อ่านอย่างเดียว ไม่ปิด / ไม่ลบอะไร)
ผล 1 บรรทัด ASCII ขึ้นการ์ด act[pup1 ...] ; ต่อโปรแกรม: <ชื่อ>=<service ที่รัน>R/u<มีตัวถอน q=ถอนเงียบได้ 1=มี 0=ไม่มี>/<วันที่สร้างโฟลเดอร์ yyMMdd>
  cp CleanPro (ต่อท้ายผู้เซ็น + sha256 ของ CleanProTray.exe) ; rv ReasonLabs ; wc Web Companion ; ho Hola ; ws WinUpdateStop ; mg MediaGet ; bt BitTorrent
  z = driver 360 : <กำลังรัน>R<ไฟล์บนดิสก์>F ; wd = Defender (R/S/D)
ไม่พิมพ์ชื่อผู้ใช้ / path
#>
param([string]$ResultPath, [string]$BackupDir, [string]$Root = '')
$ErrorActionPreference = 'Stop'
$Inv = [Globalization.CultureInfo]::InvariantCulture
# Root = โฟลเดอร์จำลองของ test (ไม่อ่าน service / registry ของเครื่องจริง)
$Base = if ($Root) { $Root } else { "$env:SystemDrive\" }
$Svc = if ($Root) { @() } else { @(Get-CimInstance Win32_BaseService -Property Name, State, StartMode, PathName) }
$Uninst = if ($Root) { @() } else {
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'Registry::HKEY_USERS\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
    @(Get-ItemProperty -Path $keys -ErrorAction SilentlyContinue | Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName })
}

function Get-Prop($O, [string]$N) { if ($O.PSObject.Properties[$N]) { "$($O.$N)" } else { '' } }
function Get-SvcState([string]$Name) {
    $s = $Svc | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
    if (-not $s) { '-' } elseif ($s.State -eq 'Running') { 'R' } elseif ($s.StartMode -eq 'Disabled') { 'D' } else { 'S' }
}

$Items = @(
    @{ Tag = 'cp'; Dir = @('Program Files*\CleanPro'); Rx = '^CleanPro'; Path = '\\CleanPro\\'; Hash = 'CleanProTray.exe' }
    @{ Tag = 'rv'; Dir = @('Program Files*\ReasonLabs'); Rx = '^RAV |^ReasonLabs'; Path = '\\ReasonLabs\\' }
    @{ Tag = 'wc'; Dir = @('Program Files*\Lavasoft\Web Companion'); Rx = '^Web Companion'; Path = '\\Lavasoft\\' }
    @{ Tag = 'ho'; Dir = @('Program Files*\Hola'); Rx = '^Hola'; Path = '\\Hola\\' }
    @{ Tag = 'ws'; Dir = @('Program Files*\NoVirusThanks\Win Update Stop'); Rx = 'Win Update Stop'; Path = '\\NoVirusThanks\\' }
    @{ Tag = 'mg'; Dir = @('Users\*\MediaGet2'); Rx = '^MediaGet'; Path = '\\MediaGet2\\' }
    @{ Tag = 'bt'; Dir = @('Users\*\AppData\Roaming\BitTorrent'); Rx = '^BitTorrent'; Path = '\\BitTorrent\\' }
)

try {
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($i in $Items) {
        $dir = @($i.Dir | ForEach-Object { Get-Item -Path (Join-Path $Base $_) -ErrorAction SilentlyContinue }) | Select-Object -First 1
        $un = @($Uninst | Where-Object { $_.DisplayName -match $i.Rx }) | Select-Object -First 1
        $on = @($Svc | Where-Object { $_.State -eq 'Running' -and "$($_.PathName)" -match $i.Path }).Count
        if (-not $dir -and -not $un) { continue }
        $u = if (-not $un) { '0' } elseif (Get-Prop $un 'QuietUninstallString') { 'q' } elseif (Get-Prop $un 'UninstallString') { '1' } else { '0' }
        $day = if ($dir) { $dir.CreationTime.ToString('yyMMdd', $Inv) } else { '-' }
        $txt = "$($i.Tag)=${on}R/u$u/$day"
        if ($i.Hash -and $dir) {
            $f = Join-Path $dir.FullName $i.Hash
            if (Test-Path -LiteralPath $f) {
                $cn = "$((Get-AuthenticodeSignature -LiteralPath $f).SignerCertificate.Subject)" -replace '^CN="?([^",]*).*$', '$1' -replace '[^A-Za-z0-9]', ''
                if (-not $cn) { $cn = 'unsigned' }
                $txt += "/$($cn.Substring(0, [Math]::Min(10, $cn.Length)))/$((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLower())"
            }
        }
        $out.Add($txt)
    }
    $drv = @(Get-ChildItem -Path (Join-Path $Base 'Windows\System32\drivers\360*.sys') -File -ErrorAction SilentlyContinue)
    $run = @($Svc | Where-Object { $_.State -eq 'Running' -and "$($_.PathName)" -match '\\360[^\\]*\.sys' }).Count
    if ($drv.Count -or $run) { $out.Add("z=${run}R$($drv.Count)F") }
    $txt = if ($out.Count) { ($out -join ' ') + " wd=$(Get-SvcState 'WinDefend')" } else { 'none' }
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $txt
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
