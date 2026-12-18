<#
เคส 2026-12-18-kmspico-fleet : เก็บข้อมูล license + ร่องรอย KMSpico แบบอ่านอย่างเดียว (ไม่แก้ / ไม่ลบอะไร)
ผล 1 บรรทัด ASCII ขึ้นการ์ด act[kms1 ...] :
  win=<รุ่น>/<lic>/<channel> kms=<loop|host|none> oa3=<รุ่นใน BIOS|none> off=<ver>/<lic>/<channel>
  pico=<สิ่งที่พบ> secoh=<sha256|none> defx=<จำนวน exclusion>[!] fw=<Domain Private Public 1/0>
ไม่พิมพ์ product key / ชื่อผู้ใช้ / IP ของ KMS host (บอกแค่ loopback หรือไม่)
#>
param([string]$ResultPath, [string]$BackupDir)
$ErrorActionPreference = 'Stop'
$WinApp = '55c92734-d682-4d71-983e-d6ec3f16059f'
$OffApp = '0ff1ce15-a989-479d-af46-f275c6370663'

function Get-Channel([string]$Desc) {
    if ($Desc -match 'KMSCLIENT|KMS_Client') { return 'KMS' }
    if ($Desc -match 'MAK') { return 'MAK' }
    if ($Desc -match 'OEM') { return 'OEM' }
    if ($Desc -match 'TIMEBASED|SUBSCRIPTION') { return 'SUB' }
    if ($Desc -match 'RETAIL') { return 'Retail' }
    'other'
}
function Get-Lic([int]$S) { switch ($S) { 1 { 'ok' } 0 { 'unlic' } default { "s$S" } } }
function Get-KmsKind([string]$H) {
    if (-not $H) { return 'none' }
    if ($H -match '^(127\.|localhost|::1)') { return 'loop' }
    'host'
}

try {
    $p = @(Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL" -ErrorAction SilentlyContinue)
    $w = $p | Where-Object { $_.ApplicationID -eq $WinApp } | Select-Object -First 1
    $ed = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).EditionID
    $win = if ($w) { "$ed/$(Get-Lic $w.LicenseStatus)/$(Get-Channel $w.Description)" } else { "$ed/nokey" }
    $kms = Get-KmsKind "$($w.KeyManagementServiceMachine)$($w.DiscoveredKeyManagementServiceMachineName)"

    $svc = Get-CimInstance SoftwareLicensingService -ErrorAction SilentlyContinue
    $oa3 = 'none'
    if ($svc -and $svc.OA3xOriginalProductKeyDescription) {
        $d = "$($svc.OA3xOriginalProductKeyDescription)"
        $oa3 = if ($d -match 'Professional') { 'Pro' } elseif ($d -match 'Core') { 'Home' } else { 'other' }
    }

    $o = @($p | Where-Object { $_.ApplicationID -eq $OffApp })
    $off = 'none'
    if ($o.Count) {
        $x = $o | Sort-Object LicenseStatus | Select-Object -Last 1
        $ver = if ("$($x.Name)" -match '(20\d\d)') { $Matches[1] } elseif ("$($x.Name)" -match 'O365|365') { '365' } elseif ("$($x.Name)" -match 'Office 16') { '16' } else { 'x' }
        $off = "$ver/$(Get-Lic $x.LicenseStatus)/$(Get-Channel $x.Description)"
        if ($kms -eq 'none') { $kms = Get-KmsKind "$($x.KeyManagementServiceMachine)$($x.DiscoveredKeyManagementServiceMachineName)" }
    }

    $pico = New-Object System.Collections.Generic.List[string]
    if (Test-Path -LiteralPath "$env:ProgramFiles\KMSpico") { $pico.Add('dir') }
    if (Test-Path -LiteralPath "${env:ProgramFiles(x86)}\KMSpico") { $pico.Add('dir86') }
    if (Get-Service -Name 'Service_KMS' -ErrorAction SilentlyContinue) { $pico.Add('svc') }
    $t = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match 'AutoPico|AutoKMS|KMSAuto|KMSpico' })
    if ($t.Count) { $pico.Add("task$($t.Count)") }
    $secoh = "$env:windir\SECOH-QAD.exe"
    $hash = 'none'
    if (Test-Path -LiteralPath $secoh) { $pico.Add('secoh'); $hash = (Get-FileHash -LiteralPath $secoh -Algorithm SHA256).Hash }
    if (Test-Path -LiteralPath "$env:windir\SECOH-QAD.dll") { $pico.Add('dll') }
    $picoTxt = if ($pico.Count) { $pico -join ',' } else { 'none' }

    $defx = 'na'
    try {
        $ex = @((Get-MpPreference).ExclusionPath | Where-Object { $_ })
        $defx = "$($ex.Count)"
        if ($ex | Where-Object { $_ -match 'KMS|pico|SECOH|\\Windows\\?$' }) { $defx += '!' }
    } catch { }

    $fw = (@('Domain', 'Private', 'Public') | ForEach-Object { if ((Get-NetFirewallProfile -Profile $_).Enabled) { '1' } else { '0' } }) -join ''

    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value ("win=$win kms=$kms oa3=$oa3 off=$off pico=$picoTxt secoh=$hash defx=$defx fw=$fw")
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
