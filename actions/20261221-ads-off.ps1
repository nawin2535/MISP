<#
ปิดโฆษณา / คำแนะนำของ Windows 5 จุด: Start, โฆษณาตามตัวบุคคล + Settings, แจ้งเตือนแนะนำ, หน้าจอล็อก, File Explorer
แตะเฉพาะค่าในตาราง $Vals ของผู้ใช้ (HKEY_USERS\<SID>) ; ไม่แตะ HKLM / service / policy / Windows Update / แจ้งเตือนของ Windows Security
- ทำเฉพาะผู้ใช้ที่ login อยู่ ไม่โหลด NTUSER.DAT เอง: ถ้าผู้ใช้ login ชนกับตอนโหลด Windows จะให้ profile ชั่วคราว
- ผู้ใช้ละ 1 ครั้ง (ไฟล์ .ok): เปิดกลับเองภายหลัง = ไม่ทับ ; ค่าเดิมอยู่ใน ads-<SID>.json เขียนครั้งเดียวก่อนแก้
- ย้อนกลับ: -Revert (คืนค่าเดิม ; เดิมไม่มีค่า = ลบค่า)
ผล 1 บรรทัด: u=<ผู้ใช้ที่ login> new=<ตั้งรอบนี้> set=<จำนวนค่าที่แก้> fail=<จำนวน>
#>
param([string]$ResultPath, [string]$BackupDir, [switch]$Revert, [string]$HiveRoot = 'Registry::HKEY_USERS')
$ErrorActionPreference = 'Stop'
$Cv = 'Software\Microsoft\Windows\CurrentVersion'
$Cdm = "$Cv\ContentDeliveryManager"
$Vals = @(
    @("$Cv\Explorer\Advanced", 'Start_IrisRecommendations'),              # Start
    @($Cdm, 'SystemPaneSuggestionsEnabled'),
    @($Cdm, 'SubscribedContent-338388Enabled'),
    @($Cdm, 'SilentInstalledAppsEnabled'),                                # ลงแอปโฆษณาเองเงียบ ๆ
    @("$Cv\AdvertisingInfo", 'Enabled'),                                  # โฆษณาตามตัวบุคคล + หน้า Settings
    @("$Cv\Privacy", 'TailoredExperiencesWithDiagnosticDataEnabled'),
    @($Cdm, 'SubscribedContent-338393Enabled'),
    @($Cdm, 'SubscribedContent-353694Enabled'),
    @($Cdm, 'SubscribedContent-353696Enabled'),
    @($Cdm, 'SubscribedContent-310093Enabled'),                           # แจ้งเตือนแนะนำ 3 ช่อง
    @($Cdm, 'SubscribedContent-338389Enabled'),
    @("$Cv\UserProfileEngagement", 'ScoobeSystemSettingEnabled'),
    @($Cdm, 'RotatingLockScreenOverlayEnabled'),                          # หน้าจอล็อก (ภาพพื้นหลังคงเดิม)
    @($Cdm, 'SubscribedContent-338387Enabled'),
    @("$Cv\Explorer\Advanced", 'ShowSyncProviderNotifications')           # File Explorer
)

function Get-Val([string]$Key, [string]$Name) {
    $k = Get-Item -LiteralPath $Key -ErrorAction SilentlyContinue
    if ($k) { $k.GetValue($Name, $null) }
}

try {
    $new = 0; $set = 0; $fail = 0
    $sids = @(Get-ChildItem -LiteralPath $HiveRoot -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName } |
        Where-Object { $_ -match '^S-1-(5-21|12-1)-[\d-]+$' -and (Test-Path -LiteralPath "$HiveRoot\$_\Software") })
    foreach ($sid in $sids) {
        $bck = Join-Path $BackupDir "ads-$sid.json"; $ok = Join-Path $BackupDir "ads-$sid.ok"
        if ($Revert) {
            if (-not (Test-Path -LiteralPath $bck)) { continue }
            $new++
            foreach ($o in @((Get-Content -Raw -LiteralPath $bck | ConvertFrom-Json).items)) {
                $key = "$HiveRoot\$sid\$($o.key)"
                try {
                    if ($o.old -ge 0) { Set-ItemProperty -LiteralPath $key -Name $o.name -Value $o.old -Type DWord }
                    elseif ($null -ne (Get-Val $key $o.name)) { Remove-ItemProperty -LiteralPath $key -Name $o.name }
                    $set++
                } catch { $fail++ }
            }
            if (-not $fail) { Remove-Item -LiteralPath $ok, $bck -Force -ErrorAction SilentlyContinue }
            continue
        }
        if (Test-Path -LiteralPath $ok) { continue }
        $new++; $bad = 0
        if (-not (Test-Path -LiteralPath $bck)) {
            # old = -1 : เดิมไม่มีค่านี้ (null จากฟังก์ชันกลายเป็น {} ใน JSON ของ PowerShell 5.1)
            $items = @(foreach ($v in $Vals) {
                $old = Get-Val "$HiveRoot\$sid\$($v[0])" $v[1]
                @{ key = $v[0]; name = $v[1]; old = $(if ($null -eq $old) { -1 } else { [int]$old }) }
            })
            @{ items = $items } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $bck -Encoding ascii
        }
        foreach ($v in $Vals) {
            $key = "$HiveRoot\$sid\$($v[0])"
            if ((Get-Val $key $v[1]) -eq 0) { continue }
            try {
                if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
                Set-ItemProperty -LiteralPath $key -Name $v[1] -Value 0 -Type DWord
                if ((Get-Val $key $v[1]) -ne 0) { throw 'readback' }
                $set++
            } catch { $bad++ }
        }
        if ($bad) { $fail += $bad } else { Set-Content -LiteralPath $ok -Value (Get-Date -Format s) -Encoding ascii }
    }
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "$(if ($Revert) { 'revert ' })u=$($sids.Count) new=$new set=$set fail=$fail"
    if ($fail) { exit 2 }
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
