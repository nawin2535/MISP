<#
lic1 : สำรวจ license Windows / Office ทั้งฟลีตแบบอ่านอย่างเดียว (ไม่แก้ / ไม่ลบอะไร) ใช้จัดลำดับเครื่องที่ต้องลง Windows ใหม่
แทน kms1 (20261218-kms-inventory.ps1): ผลสั้นลงให้พ้นจุดตัดของการ์ด + วันที่ KMS เหลือ + TPM
ผล 1 บรรทัด ASCII ขึ้นการ์ด act[lic1 ...] :
  w=<รุ่น>/<สถานะ>/<ช่อง>[/<วันที่ KMS เหลือ>d][/gen]  gen = ใช้ key กลางของ Microsoft (digital license : บอกไม่ได้ว่าซื้อหรือไม่)
  k=<loop|host|none>  KMS host ที่ตั้งไว้
  b=<รุ่นของ key ที่โรงงานฝังใน BIOS | key = มีแต่ไม่บอกรุ่น | none | ? = อ่านไม่ได้>
  o=<ปี>/<สถานะ>/<ช่อง>[/<วัน>d] สูงสุด 2 ตัว คั่นด้วย +  ; none = ไม่มีใน WMI (Microsoft 365 ที่ login ก็เป็น none ได้)
  p=<ร่องรอยตัว activate ที่พบ>  t=<รุ่น TPM | none | ?>
  สถานะ: ok = ใช้ได้ , unlic = ไม่มี license , s2-s6 = หมดอายุ / ช่วงผ่อนผัน / เตือน
ไม่พิมพ์ product key / ชื่อผู้ใช้ / ชื่อเครื่อง / IP ของ KMS host
#>
param([string]$ResultPath, [string]$BackupDir)
$ErrorActionPreference = 'Stop'
$WinApp = '55c92734-d682-4d71-983e-d6ec3f16059f'
$OffApp = '0ff1ce15-a989-479d-af46-f275c6370663'
# เครื่องของผู้ดูแล : ไม่แตะ (user สั่ง 23 ธ.ค. 69)
$SkipAgents = @('014', '015')
# 5 ตัวท้ายของ key กลางที่ Microsoft ประกาศ (ไม่ใช่ key ของใคร): Pro / Home / Home SL
$GenericTail = @('3V66T', '8HVX7', '6F4BT')

function Get-AgentNo([string]$File = (Join-Path ${env:ProgramFiles(x86)} 'ossec-agent\client.keys')) {
    try { "$(Get-Content -LiteralPath $File -TotalCount 1)".Split(' ')[0] } catch { '' }
}
function Get-Channel([string]$Desc) {
    if ($Desc -match 'KMSCLIENT|KMS_Client') { return 'KMS' }
    if ($Desc -match 'MAK') { return 'MAK' }
    if ($Desc -match 'OEM_DM') { return 'OEMDM' }
    if ($Desc -match 'OEM_COA') { return 'OEMCOA' }
    if ($Desc -match 'OEM') { return 'OEM' }
    if ($Desc -match 'TIMEBASED|SUBSCRIPTION') { return 'SUB' }
    if ($Desc -match 'RETAIL') { return 'Retail' }
    'other'
}
function Get-Lic([int]$S) { switch ($S) { 1 { 'ok' } 0 { 'unlic' } default { "s$S" } } }
function Get-Edition([string]$E) {
    switch -Regex ($E) { '^Professional$' { return 'Pro' } '^CoreSingleLanguage$' { return 'HomeSL' } '^Core$' { return 'Home' } '^$' { return '?' } }
    $E.Substring(0, [Math]::Min(12, $E.Length)) -replace '[^A-Za-z0-9]', ''
}
function Get-BiosEdition($Svc) {
    if (-not $Svc) { return '?' }
    if (-not $Svc.OA3xOriginalProductKey) { return 'none' }
    $d = "$($Svc.OA3xOriginalProductKeyDescription)"
    if ($d -match 'Professional') { return 'Pro' }
    if ($d -match 'CoreSingleLanguage') { return 'HomeSL' }
    if ($d -match 'Core') { return 'Home' }
    'key'
}
function Get-KmsKind([string]$H) {
    if (-not $H) { return 'none' }
    if ($H -match '^(127\.|localhost|::1)') { return 'loop' }
    'host'
}
# ใช้ได้มาก่อน ; เครื่องที่ลง Office ซ้อนกันจะเห็นตัวที่ใช้งานจริงก่อน
function Sort-Product($List) { @($List | Sort-Object @{ Expression = { if ($_.LicenseStatus -eq 1) { 0 } elseif ($_.LicenseStatus -eq 0) { 2 } else { 1 } } }) }
function Format-Product($X, [string]$Name) {
    $ch = Get-Channel $X.Description
    $s = "$Name/$(Get-Lic $X.LicenseStatus)/$ch"
    if ($ch -eq 'KMS') { $s += "/$([int][Math]::Floor($X.GracePeriodRemaining / 1440))d" }
    elseif ($X.PartialProductKey -in $GenericTail) { $s += '/gen' }
    $s
}
function Get-OfficeName([string]$N) {
    if ($N -match '(20\d\d)') { return $Matches[1] }
    if ($N -match '365') { return '365' }
    if ($N -match 'Office 1[4-6]') { return ($N -replace '.*Office (1[4-6]).*', '$1') }
    'x'
}

function Get-Trace {
    $p = New-Object System.Collections.Generic.List[string]
    foreach ($d in "$env:ProgramFiles\KMSpico", "${env:ProgramFiles(x86)}\KMSpico", "$env:windir\AutoKMS", "$env:ProgramData\KMSAuto", "$env:ProgramData\KMSAutoS", "$env:windir\KMSAutoS") {
        if (Test-Path -LiteralPath $d) { $p.Add('dir'); break }
    }
    $s = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { "$($_.Name)|$($_.DisplayName)" -match 'KMSELDI|Service_KMS|KMS-R@1n|KMSpico|AutoKMS|KMSAuto|KMSEmulator' })
    if ($s.Count) { $p.Add($(if ($s | Where-Object { "$($_.Status)" -eq 'Running' }) { 'svcR' } else { 'svc' })) }
    if (@(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match 'AutoPico|AutoKMS|KMSAuto|KMSpico|KMS-R@1n|AAct' }).Count) { $p.Add('task') }
    if ((Test-Path -LiteralPath "$env:windir\SECOH-QAD.exe") -or (Test-Path -LiteralPath "$env:windir\SECOH-QAD.dll")) { $p.Add('secoh') }
    if ($p.Count) { $p -join ',' } else { 'none' }
}

# dot-source (test) = โหลดฟังก์ชันอย่างเดียว
if ($MyInvocation.InvocationName -eq '.') { return }
try {
    if ((Get-AgentNo) -in $SkipAgents) { Set-Content -LiteralPath $ResultPath -Encoding ascii -Value 'skip-admin'; exit 0 }
    # อ่านไม่ได้ = ต้องล้มให้เห็น ห้ามรายงานว่าไม่มี license
    $all = @(Get-CimInstance SoftwareLicensingProduct -Filter 'PartialProductKey IS NOT NULL')
    $svc = Get-CimInstance SoftwareLicensingService -ErrorAction SilentlyContinue
    $ed = Get-Edition (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID

    $w = Sort-Product ($all | Where-Object { $_.ApplicationID -eq $WinApp }) | Select-Object -First 1
    $win = if ($w) { Format-Product $w $ed } else { "$ed/nokey" }
    $o = @(Sort-Product ($all | Where-Object { $_.ApplicationID -eq $OffApp }) | ForEach-Object { Format-Product $_ (Get-OfficeName $_.Name) } | Select-Object -Unique -First 2)
    $off = if ($o.Count) { $o -join '+' } else { 'none' }
    $h = @($all | ForEach-Object { "$($_.KeyManagementServiceMachine)$($_.DiscoveredKeyManagementServiceMachineName)" } | Where-Object { $_ }) + "$($svc.KeyManagementServiceMachine)" | Where-Object { $_ } | Select-Object -First 1

    $tpm = '?'
    try {
        $t = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm
        $tpm = if ($t) { "$($t.SpecVersion)".Split(',')[0].Trim() } else { 'none' }
    } catch { }

    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "w=$win k=$(Get-KmsKind $h) b=$(Get-BiosEdition $svc) o=$off p=$(Get-Trace) t=$tpm"
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
