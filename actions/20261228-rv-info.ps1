<#
อ่านอย่างเดียว ก่อนออกแบบการถอน: ReasonLabs RAV (076 084 151) และ driver BdDci ที่มากับ Web Companion (154)
RAV เป็น antivirus ที่กันตัวเองได้ ถอนผิดลำดับ = เครื่องไม่มีตัวป้องกัน / DNS ใช้ไม่ได้ ; BdDci กรองเครือข่าย ลบแล้วมีกฎกรองถาวรค้าง = เน็ตหลุดหลัง Restart
ผล: n = service ที่รัน/ทั้งหมด , pl = service:LaunchProtected (3 = ระบบกันหยุด/ลบ) , sy = สิทธิ์ของ SYSTEM ต่อ rsEngineSvc ,
     un = ตัวถอน:ผู้เซ็น:ตัวเลือก , dns = การ์ดเครือข่ายที่ชี้ DNS กลับเข้าเครื่อง , wd = Defender (service/on/rt/อายุฐานข้อมูล) , pol = policy ปิด Defender ,
     av = antivirus ที่ลงทะเบียนกับ Windows , wfp = กฎกรองเครือข่ายถาวรที่พึ่ง driver (จำนวน:ชื่อ)
ไม่พิมพ์ชื่อผู้ใช้ / path / IP: ข้อความที่มี \ หรือ : ถูกแทนด้วยคำว่า path
#>
param([string]$ResultPath, [string]$BackupDir, [string]$TestXml)
$ErrorActionPreference = 'Stop'
$SvcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services'
function Get-Val([string]$K, [string]$N) { $p = Get-ItemProperty -LiteralPath $K -ErrorAction SilentlyContinue; if ($p -and $p.PSObject.Properties[$N]) { "$($p.$N)" } }
function Get-Safe([string]$T, [int]$Max) { if ($T -match '[\\/:]') { 'path' } else { $x = $T -replace '[^A-Za-z0-9]'; $x.Substring(0, [Math]::Min($Max, $x.Length)) } }
function Get-Uninst([string]$Id, [string]$Cmd) {
    if ($Cmd -notmatch '^"?(.+?\.exe)"?\s*(.*)$') { return "$(Get-Safe $Id 20):noexe" }
    $exe = $Matches[1]
    $opt = @($Matches[2] -split '\s+' | Where-Object { $_ -match '^[-/]{1,2}[A-Za-z-]{1,20}$' }) -join ''
    $sig = if (Test-Path -LiteralPath $exe) { "$((Get-AuthenticodeSignature -LiteralPath $exe).Status)" } else { 'nofile' }
    $leaf = if ($exe -match '(?i)^C:\\Program Files( \(x86\))?\\') { Get-Safe ((Split-Path $exe -Leaf) -replace '\.exe$') 20 } else { 'other' }   # นอก Program Files ชื่อไฟล์อาจมีชื่อผู้ใช้
    "$(Get-Safe $Id 20):${leaf}:${sig}:$opt"
}
function Get-Wfp {
    $f = if ($TestXml) { $TestXml } else { Join-Path $BackupDir 'wfp-filters.xml' }
    try {
        if (-not $TestXml) { $null = & "$env:SystemRoot\System32\netsh.exe" wfp show filters "file=$f" }
        $x = New-Object Xml.XmlDocument; $x.XmlResolver = $null; $x.Load($f)
        $r = @($x.SelectNodes('//item[flags/item="FWPM_FILTER_FLAG_PERSISTENT" and starts-with(action/type,"FWP_ACTION_CALLOUT")]'))
        "$($r.Count)/$($x.SelectNodes('//item[filterKey]').Count):$(@($r | ForEach-Object { Get-Safe "$($_.SelectSingleNode('displayData/name').InnerText)" 30 } | Select-Object -Unique -First 6) -join '+')"
    } catch { 'na' } finally { if (-not $TestXml) { [IO.File]::Delete($f) } }
}
try {
    if ($TestXml) { Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "wfp=$(Get-Wfp) un=$(Get-Uninst 'RAV:x' '"C:\Users\somchai\a b\Un.exe" /S --dir=C:\Users\somchai C:\Users\somchai\x -silent') $(Get-Uninst 'M' 'MsiExec /X{1}') $(Get-Uninst 'E' '"C:\Program Files\ReasonLabs\EPP\Uninst-x.exe" /S')"; exit 0 }
    $s = @(Get-CimInstance Win32_BaseService -Property Name, State, PathName | Where-Object { $_.PathName -match '\\ReasonLabs\\' -or $_.Name -match '^(rs(Dwf|Kernel|Elam|Cam)|BdDci$)' })
    if (-not $s) { Set-Content -LiteralPath $ResultPath -Encoding ascii -Value 'not-found'; exit 0 }
    $pl = @($s | ForEach-Object { $v = Get-Val "$SvcKey\$($_.Name)" 'LaunchProtected'; if ($v -and $v -ne '0') { "$($_.Name -replace '\..*$'):$v" } }) -join '+'
    $sd = (& "$env:SystemRoot\System32\sc.exe" sdshow rsEngineSvc) -join ''
    $sy = if ($sd -match '\(A;[^;]*;([A-Z]+);;;SY\)') { $Matches[1] } else { '?' }
    $un = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object { $_.PSObject.Properties['UninstallString'] -and $_.UninstallString -match '\\ReasonLabs\\' } | ForEach-Object { Get-Uninst $_.PSChildName $_.UninstallString }) -join '+'
    $dns = @(Get-DnsClientServerAddress -ErrorAction SilentlyContinue | Where-Object { @($_.ServerAddresses | Where-Object { $_ -match '^(127\.|::1$)' }).Count }).Count
    $mp = try { Get-MpComputerStatus -ErrorAction Stop } catch { $null }
    $wd = "$((Get-Service WinDefend -ErrorAction SilentlyContinue).Status)/$($mp.AntivirusEnabled)/$($mp.RealTimeProtectionEnabled)/$($mp.AntivirusSignatureAge)"
    $pk = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    $pol = @('DisableAntiSpyware', 'DisableAntiVirus' | Where-Object { (Get-Val $pk $_) -eq '1' }).Count
    $av = try { @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { "$(Get-Safe $_.displayName 30):$('{0:X}' -f [int]$_.productState)" }) -join '+' } catch { 'na' }
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "n=$(@($s | Where-Object { $_.State -eq 'Running' }).Count)/$($s.Count) pl=$pl sy=$sy un=$un dns=$dns wd=$wd pol=$pol av=$av wfp=$(Get-Wfp)"
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
