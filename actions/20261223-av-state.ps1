<#
สถานะตัวป้องกันไวรัสของเครื่อง (อ่านอย่างเดียว) + เปิด Microsoft Defender กลับ เฉพาะ agent ID ใน $EnforceAgents
- ค่าเริ่ม = รายงานอย่างเดียว ; เปิดจริงหลังเห็นผลการ์ดและอนุมัติรายเครื่อง
- มีตัวป้องกันยี่ห้ออื่นทำงานอยู่ = ไม่แตะ (สองตัวพร้อมกัน = เครื่องช้า / ล็อกไฟล์กัน)
- ค่า policy ที่ปิด Defender ถูกเก็บเป็น JSON ใน BackupDir ก่อนลบ ; ถอย = -Revert
- ไม่ลบ exclusion และไม่เพิ่ม exclusion (รายงานจำนวน ; ! = มีรายการน่าสงสัย)
ผล 1 บรรทัด: m=<report|fix> on=<1|0> rt=<1|0> st=<start type> pol=<ค่าที่ปิดอยู่|none> sig=<อายุ signature วัน|na>
  oth=<ยี่ห้ออื่น:on/off|none|na> x=<จำนวน exclusion>[!] lic=<วันที่เหลือของ license แบบ KMS|perm|na> [did=...]
exit: 0 ปกติ ; 3 ไม่มีตัวป้องกันทำงาน (ขึ้น WARN ที่การ์ด) ; 1 error
#>
param([string]$ResultPath, [string]$BackupDir, [string]$RegRoot = 'HKLM:\SOFTWARE', [switch]$Revert, [switch]$LibOnly)
$ErrorActionPreference = 'Stop'
$EnforceAgents = @('141', '147')
$SigMaxDays = 3
$PolicyKey  = "$RegRoot\Policies\Microsoft\Windows Defender"
$LocalKey   = "$RegRoot\Microsoft\Windows Defender"
# ค่า 1 = ปิดการป้องกัน ; ชื่อย่อ = ที่ขึ้นการ์ด
$OffValues = @(
    @{ C = 'spy';  K = $PolicyKey;                            N = 'DisableAntiSpyware' }
    @{ C = 'av';   K = $PolicyKey;                            N = 'DisableAntiVirus' }
    @{ C = 'rt';   K = "$PolicyKey\Real-Time Protection";     N = 'DisableRealtimeMonitoring' }
    @{ C = 'bm';   K = "$PolicyKey\Real-Time Protection";     N = 'DisableBehaviorMonitoring' }
    @{ C = 'oa';   K = "$PolicyKey\Real-Time Protection";     N = 'DisableOnAccessProtection' }
    @{ C = 'so';   K = "$PolicyKey\Real-Time Protection";     N = 'DisableScanOnRealtimeEnable' }
    @{ C = 'io';   K = "$PolicyKey\Real-Time Protection";     N = 'DisableIOAVProtection' }
    @{ C = 'loc';  K = $LocalKey;                             N = 'DisableAntiSpyware' }
    @{ C = 'locv'; K = $LocalKey;                             N = 'DisableAntiVirus' }
)

function Get-AgentId {
    $k = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent\client.keys'
    if (Test-Path -LiteralPath $k) { "$(Get-Content -LiteralPath $k -TotalCount 1 -ErrorAction SilentlyContinue)".Split(' ')[0] }
}
function Get-RegValue([string]$K, [string]$N) { (Get-ItemProperty -LiteralPath $K -ErrorAction SilentlyContinue).$N }
function Get-OffPolicies { @($OffValues | Where-Object { (Get-RegValue $_.K $_.N) -eq 1 }) }
function Get-StartType { "$((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\WinDefend' -ErrorAction SilentlyContinue).Start)" }
# service หยุด = cmdlet นี้ throw -> ถือว่าไม่ทำงาน
function Get-Mp { try { Get-MpComputerStatus -ErrorAction Stop } catch { $null } }
function Get-AvProducts { try { @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop) } catch { $null } }
function Get-LicenseRows { @(Get-CimInstance SoftwareLicensingProduct -Filter 'PartialProductKey IS NOT NULL' -ErrorAction SilentlyContinue) }
function Get-ExclusionPaths {
    $i = Get-Item -LiteralPath "$LocalKey\Exclusions\Paths" -ErrorAction SilentlyContinue
    if ($i) { @($i.GetValueNames()) } else { @() }
}
function Get-MpCmd {
    $p = @(Get-ChildItem "$env:ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime)
    if ($p.Count) { $p[-1].FullName } else { "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" }
}
function Invoke-MpCmd([string[]]$A, [int]$Sec) {
    $e = Get-MpCmd
    if (-not (Test-Path -LiteralPath $e)) { return -2 }
    $p = Start-Process -FilePath $e -ArgumentList $A -WindowStyle Hidden -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit($Sec * 1000)) { try { $p.Kill() } catch { }; return -1 }
    [int]$p.ExitCode
}
function Start-Defender { try { Start-Service WinDefend -ErrorAction Stop; $true } catch { $false } }
function Enable-Realtime { try { Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop } catch { } }

# productState: nibble ที่ 4 จากท้าย (0x1000) = เปิดอยู่
function Get-OtherAv {
    $all = Get-AvProducts
    if ($null -eq $all) { return @{ Txt = 'na'; On = $false } }
    $o = @($all | Where-Object { $_.displayName -notmatch 'Defender' })
    if (-not $o.Count) { return @{ Txt = 'none'; On = $false } }
    $on = $false
    $t = foreach ($x in $o) {
        $r = ((([int]$x.productState) -shr 12) -band 0xF) -eq 1
        if ($r) { $on = $true }
        $n = "$($x.displayName)" -replace '[^A-Za-z0-9]'
        "$($n.Substring(0, [Math]::Min(10, $n.Length))):$(if ($r) { 'on' } else { 'off' })"
    }
    @{ Txt = ($t -join '+'); On = $on }
}
function Get-LicDays {
    $r = @(Get-LicenseRows)
    if (-not $r.Count) { return 'na' }
    $k = @($r | Where-Object { "$($_.Description)" -match 'KMSCLIENT|KMS_Client' })
    if (-not $k.Count) { return 'perm' }
    "$([Math]::Floor(($k | Measure-Object GracePeriodRemaining -Minimum).Minimum / 1440))"
}
function Get-State {
    $mp = Get-Mp
    $x = @(Get-ExclusionPaths)
    $age = if ($mp -and [long]$mp.AntivirusSignatureAge -lt 65535) { "$($mp.AntivirusSignatureAge)" } else { 'na' }
    $off = @(Get-OffPolicies)
    @{
        On  = [bool]($mp -and $mp.AntivirusEnabled); Rt = [bool]($mp -and $mp.RealTimeProtectionEnabled); Sig = $age
        St  = Get-StartType; Oth = Get-OtherAv; Off = $off
        Pol = $(if ($off.Count) { ($off | ForEach-Object { $_.C }) -join '+' } else { 'none' })
        X   = "$($x.Count)$(if ($x | Where-Object { $_ -match 'KMS|pico|SECOH|\\Windows\\?$|\\Temp\\?$|^[A-Za-z]:\\?$' }) { '!' })"
        Lic = Get-LicDays
    }
}
function Format-State($S, [string]$M, [string]$Did) {
    $b = { param($v) if ($v) { 1 } else { 0 } }
    $t = "m=$M on=$(& $b $S.On) rt=$(& $b $S.Rt) st=$($S.St) pol=$($S.Pol) sig=$($S.Sig) oth=$($S.Oth.Txt) x=$($S.X) lic=$($S.Lic)"
    if ($Did) { "$t did=$Did" } else { $t }
}

# ของเดิมเก็บครั้งแรกครั้งเดียว: รอบถัดไปค่าถูกลบไปแล้ว เขียนทับ = ถอยไม่ได้
function Clear-OffPolicies($Off) {
    $f = Join-Path $BackupDir 'av-policy.json'
    if (-not (Test-Path -LiteralPath $f)) {
        ConvertTo-Json @($Off | ForEach-Object { @{ K = $_.K; N = $_.N } }) | Set-Content -LiteralPath $f -Encoding UTF8
    }
    foreach ($o in $Off) { Remove-ItemProperty -LiteralPath $o.K -Name $o.N -Force -ErrorAction SilentlyContinue }
    @(Get-OffPolicies).Count -eq 0
}
function Restore-OffPolicies {
    $f = Join-Path $BackupDir 'av-policy.json'
    if (-not (Test-Path -LiteralPath $f)) { return 0 }
    $l = @(Get-Content -Raw -LiteralPath $f -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_ })
    foreach ($o in $l) {
        if (-not (Test-Path -LiteralPath $o.K)) { New-Item -Path $o.K -Force | Out-Null }
        Set-ItemProperty -LiteralPath $o.K -Name $o.N -Value 1 -Type DWord
    }
    $l.Count
}

function Invoke-Main {
    if ($Revert) { return @{ Txt = "m=revert set=$(Restore-OffPolicies)"; Rc = 0 } }
    $s = Get-State
    $m = if ((Get-AgentId) -in $EnforceAgents) { 'fix' } else { 'report' }
    $did = New-Object System.Collections.Generic.List[string]
    if ($m -eq 'fix') {
        if ($s.Oth.On) { $did.Add('skip-other-av') }
        else {
            if ($s.Off.Count) { $did.Add($(if (Clear-OffPolicies $s.Off) { 'pol' } else { 'pol-denied' })) }
            if (-not $s.On) {
                [void](Invoke-MpCmd @('-wdenable') 60)
                $did.Add($(if (Start-Defender) { 'svc' } else { 'need-restart' }))
            }
            if (-not $s.Rt) { Enable-Realtime }
            $n = Get-Mp
            # Windows Update ถูกปิดได้ -> ดึง signature จาก Microsoft ตรง (MMPC) ไม่ผ่าน wuauserv
            if ($n -and ([long]$n.AntivirusSignatureAge -gt $SigMaxDays)) { $did.Add("sig$(Invoke-MpCmd @('-SignatureUpdate', '-MMPC') 180)") }
            $s = Get-State
        }
    }
    $ok = ($s.On -and $s.Rt) -or $s.Oth.On
    @{ Txt = (Format-State $s $m ($did -join '+')); Rc = $(if ($ok) { 0 } else { 3 }) }
}

if ($LibOnly) { return }
try {
    $r = Invoke-Main
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $r.Txt
    exit $r.Rc
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
