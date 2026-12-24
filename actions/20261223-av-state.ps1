<#
สถานะตัวป้องกันไวรัสของเครื่อง (อ่านอย่างเดียว) + เปิด Microsoft Defender กลับ เฉพาะ agent ID ใน $EnforceAgents
- ค่าเริ่ม = รายงานอย่างเดียว ; เปิดจริงหลังเห็นผลการ์ดและอนุมัติรายเครื่อง
- มีตัวป้องกันยี่ห้ออื่นทำงานอยู่ = ไม่แตะ (สองตัวพร้อมกัน = เครื่องช้า / ล็อกไฟล์กัน)
- ค่า policy ที่ปิด Defender ถูกเก็บเป็น JSON ใน BackupDir ก่อนลบ ; ถอย = -Revert
- ไม่ลบ exclusion และไม่เพิ่ม exclusion (รายงานจำนวน ; ! = มีรายการน่าสงสัย)
ผล 1 บรรทัด: m=<report|fix> on=<1|0> rt=<1|0> st=<start type> pol=<ค่าที่ปิดอยู่|none> sig=<อายุ signature วัน|na>
  oth=<ยี่ห้ออื่น:on/off|none|na> x=<จำนวน exclusion>[!] lic=<วันที่เหลือของ license แบบ KMS|perm|na> [did=...]
exit: 0 ปกติ ; 3 ไม่มีตัวป้องกันทำงาน ; 4 ทำงานแต่ฐานข้อมูลไวรัสเก่าเกิน $SigFullDays วัน (3 4 ขึ้น WARN ที่การ์ด) ; 1 error
did=full<rc> ลงฐานข้อมูลเต็มจาก Microsoft (~220 MB ตรวจลายเซ็นก่อนรัน) ; dl<rc>-<MB>m โหลดยังไม่จบ รอบหน้าโหลดต่อ ; ready โหลดจบแต่เวลาไม่พอ รอบหน้าลง
#>
param([string]$ResultPath, [string]$BackupDir, [string]$RegRoot = 'HKLM:\SOFTWARE', [switch]$Revert, [switch]$LibOnly)
$ErrorActionPreference = 'Stop'
$EnforceAgents = @('037', '135', '141', '143', '145', '146', '147', '156')
$SigMaxDays = 3
# เก่ากว่านี้ -SignatureUpdate คืน 2 ทุกเครื่องที่ลอง (24 ธ.ค. 69: 141 147) -> ลงชุดเต็มแทน
$SigFullDays = 30
# client-hygiene ตัดงานที่ 300 วินาที
$BudgetSec = 270
$Clock = [Diagnostics.Stopwatch]::StartNew()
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
function Get-Left { [int]($BudgetSec - $Clock.Elapsed.TotalSeconds) }
function Invoke-MpCmd([string[]]$A, [int]$Sec) { Invoke-Exe (Get-MpCmd) $A $Sec }
function Invoke-Exe([string]$e, [string[]]$A, [int]$Sec) {
    if (-not (Test-Path -LiteralPath $e)) { return -2 }
    $p = Start-Process -FilePath $e -ArgumentList $A -WindowStyle Hidden -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit($Sec * 1000)) { try { $p.Kill() } catch { }; return -1 }
    [int]$p.ExitCode
}
# ไฟล์โหลดไม่ครบ = ลายเซ็นไม่ผ่าน ; ตรวจชื่อเดิมด้วย กันไฟล์อื่นที่ Microsoft เซ็น
function Test-SigPackage([string]$F) {
    if (-not (Test-Path -LiteralPath $F)) { return $false }
    $g = Get-AuthenticodeSignature -LiteralPath $F
    "$($g.Status)" -eq 'Valid' -and $g.SignerCertificate.Subject -match '(^|, )O=Microsoft Corporation(,|$)' -and (Get-Item -LiteralPath $F).VersionInfo.OriginalFilename -eq 'mpam-fe.exe'
}
function Update-FullSig {
    $f = Join-Path $BackupDir 'mpam-fe.exe'
    if (-not (Test-SigPackage $f)) {
        $sec = [Math]::Min(170, (Get-Left) - 70)
        if ($sec -lt 20) { return 'dl-notime' }
        $u = 'https://go.microsoft.com/fwlink/?LinkID=121721&arch=' + $(if ([Environment]::Is64BitOperatingSystem) { 'x64' } else { 'x86' })
        # หลัง FortiGate / เน็ตที่ถาม CRL ไม่ได้ curl จะล้ม (35) ; ข้ามได้เพราะตรวจลายเซ็นไฟล์ก่อนรันเสมอ
        $rc = Invoke-Exe "$env:SystemRoot\System32\curl.exe" @('-sSfL', '--ssl-no-revoke', '-C', '-', '--max-time', "$sec", '-o', "`"$f`"", "`"$u`"") ($sec + 10)
        # 28 = หมดเวลา, 18 / 56 = สายหลุด, -1 = เราตัดเอง -> เก็บไว้โหลดต่อ ; อย่างอื่นเริ่มใหม่
        if ($rc -ne 0) {
            $mb = if (Test-Path -LiteralPath $f) { [int]((Get-Item -LiteralPath $f).Length / 1MB) } else { 0 }
            if ($rc -notin 28, 18, 56, -1) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
            return "dl$rc-${mb}m"
        }
        if (-not (Test-SigPackage $f)) { Remove-Item -LiteralPath $f -Force; return 'badsign' }
    }
    if ((Get-Left) -lt 60) { return 'ready' }
    $rc = Invoke-Exe $f @('-q') ((Get-Left) - 15)
    if ($rc -ne -1) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    "full$rc"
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
            if ($n -and ([long]$n.AntivirusSignatureAge -gt $SigFullDays)) { $did.Add("$(Update-FullSig)") }
            elseif ($n -and ([long]$n.AntivirusSignatureAge -gt $SigMaxDays)) { $did.Add("sig$(Invoke-MpCmd @('-SignatureUpdate', '-MMPC') 180)") }
            # engine เก่ามากเปิดแบบทันทีไม่ขึ้นจนกว่าจะได้ชุดใหม่ -> สั่งซ้ำหลังลง
            $n = Get-Mp
            if ($n -and -not $n.RealTimeProtectionEnabled) { Enable-Realtime }
            $s = Get-State
        }
    }
    $ok = ($s.On -and $s.Rt) -or $s.Oth.On
    @{ Txt = (Format-State $s $m ($did -join '+')); Rc = $(if (-not $ok) { 3 } elseif (-not $s.Oth.On -and ($s.Sig -eq 'na' -or [int]$s.Sig -gt $SigFullDays)) { 4 } else { 0 }) }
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
