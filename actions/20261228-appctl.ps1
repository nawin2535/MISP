<#
App Control for Business: ห้ามโปรแกรมตามผู้เซ็น แบบ audit (บันทึกอย่างเดียว ไม่บล็อก) ; ต้นฉบับ + แผน อยู่ใน repo CSOC (app-control)
ค่าเริ่ม = อ่านอย่างเดียว ; ติดตั้งเฉพาะ agent ID ใน $InstallAgents ; ถอนเฉพาะใน $UndoAgents ('*' = ทุกเครื่อง) ถอนชนะติดตั้ง
- ติดตั้งได้เฉพาะเครื่องใน $PilotAgents ; '*' หรือเครื่องอื่นถูกปฏิเสธ (m=skip-star / skip-nonpilot exit 2) จนกว่าจะตั้ง $AllFleet = $true แยกอีกตัว
- ปฏิเสธ policy ที่ไม่ใช่ audit ทุกกรณี (ตรวจ bit ใน binary ก่อนวาง) ; แตะเฉพาะไฟล์ GUID ของเรา ไม่แตะ policy ของ Windows
- มี CiTool (Windows 11 22H2 ขึ้นไป) = มีผลทันที ; ไม่มี = วางไฟล์ รอ Restart จริง (Shut down แบบ Fast Startup อาจไม่พอ) ไม่สั่ง restart เอง
- canary: สำเนา choice.exe ในโฟลเดอร์ของเรา ถูกกฎห้าม = ต้องเกิด event 3076 ทุกครั้งที่รัน -> แยก "ไม่มีของต้องห้าม" ออกจาก "policy ไม่ทำงาน"
- log CodeIntegrity ค่าเริ่ม 1 MB เก็บได้ไม่กี่ชั่วโมง -> ขยายตอนติดตั้ง คืนค่าเดิมตอนถอน
ผล 1 บรรทัด ASCII: m=<report|audit|undo|skip-เหตุผล> os=<build> sku=<เลข> ci=<1|0 มี CiTool> pol=<none|active|pending|dead|lost|gone>
  can=<1|0|-> n=<event ของเราตั้งแต่อ่านครั้งก่อน> v=<ผู้ผลิต:จำนวน,..|-> log=<ย้อนได้กี่ชั่วโมง> gap=<ชั่วโมงที่ log ถูกทับก่อนอ่าน>
  ต่อจาก v= เฉพาะเมื่อมีเรื่อง (การ์ดตัดท้ายบรรทัดได้ จึงอยู่ก่อน log=): BLOCKED=<จำนวน 3077> ; cut=1 miss=<MMddTHHmm-MMddTHHmm,..> ช่วงที่มี event แต่อ่านไม่ครบ (n ต่ำกว่าจริง) ; cutv=1 อ่านลายเซ็นไม่ครบ (n ถูก แต่บางตัวเป็น unk)
  logsize=fail คืนขนาด log ไม่ได้ ; listed=1 สั่งถอนแล้ว (ก่อน 24H2: restart แล้วด้วย) แต่ไฟล์หรือรายการใน CiTool ยังอยู่
  sac=<Smart App Control 0 ปิด 1 เปิด 2 ประเมิน> bl=<BitLocker 1|0|na> re=<WinRE 1|0|na> boot=<วินาทีบูตล่าสุด|na> lp=<อ่านรายการ policy ได้ ok|err|na ไม่มี CiTool>
  state=bad ไฟล์สถานะเสีย ; canerr=1 รัน canary ไม่ได้
exit: 0 ปกติ ; 1 error ; 2 ไม่ติดตั้ง (skip) ; 3 วางแล้ว restart แล้ว แต่ canary ไม่ขึ้น หรือถอนแล้วยัง listed ; 4 ไฟล์ policy หายเอง (มีคนลบ) วางใหม่แล้ว
  5 พบ event 3077 (บล็อกจริง) ของ policy เรา ; 2-5 ขึ้น WARN ที่การ์ด
#>
param([string]$ResultPath, [string]$BackupDir, [string]$SysDir, [switch]$LibOnly)
$ErrorActionPreference = 'Stop'
$InstallAgents = @('041', '079', '086')
$UndoAgents = @()
$PilotAgents = '041', '079', '086', '139', '077', '093'
$AllFleet = $false
# POLICY-BEGIN (build-policy.ps1)
$PolicyId = '{E6D42269-6F36-47C1-87B4-2E5CDBBF3420}'
$PolicyName = 'CSOC-DenyVendors-Audit'
$PolicySha = 'F53E6155FC8F377957BDF9E5A88458258C1B185F8F5AE0016894EE6EB8C73ED4'
$Vendors = @{
    'WPS SOFTWARE PTE. LTD.' = 'wps'
    'Zhuhai Kingsoft Office Software Co., Ltd.' = 'kso'
    'Beijing Qihu Technology Co., Ltd.' = 'qihu'
    'Infatica Pte. Ltd.' = 'infatica'
    'Opera Norway AS' = 'opera'
    'Beellet UAB' = 'beellet'
}
$PolicyB64 = @'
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
bgBkAG8AcgBzAC0AQQB1AGQAaQB0AAAAAAADAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAUAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGAAAAaSLU5jZvwUeHtC5c2780IGki1OY2b8FHh7QuXNu/NCAAAAAABwAAAG4AAAAl
AE8AUwBEAFIASQBWAEUAJQBcAFAAcgBvAGcAcgBhAG0AIABGAGkAbABlAHMAXABTAFMASgBNAFUASwBcAGEAcABwAGMAdABsAFwAYQBwAHAAYwB0AGwALQBjAGEAbgBhAHIAeQAuAGUA
eABlAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAAAAAAAAAAkAAAA=
'@
# POLICY-END
$Log = 'Microsoft-Windows-CodeIntegrity/Operational'
$LogBytes = 20MB
$MinBuild = 18362
$CanaryWait = 3
# client-hygiene ตัดงานที่ 300 วินาที ; อ่านไม่จบต้องยังจด LastRead ได้ ไม่งั้นติดที่เดิมทุกวัน
$ReadBudget = 60
# Get-WinEvent หยุดกลางคันไม่ได้ -> จำกัดจำนวน ; ~6 วินาทีบนเครื่อง admin (0.6 ms/event) เผื่อเครื่องช้า 5 เท่ายังทัน 300 วินาที
$MaxRead = 10000
$DefaultLogBytes = 1052672
# Windows ที่ไม่มี update เม.ย. 2024 จอฟ้าเมื่อ policy เกิน 32 -> เผื่อไว้
$MaxPolicies = 24
$AuditBit = 0x10000
$DynCodeBit = 0x100000
# BitLocker เปิดอยู่ / อ่านค่าไม่ได้ = ติดตั้งได้เฉพาะเครื่องที่ยืนยันแล้วว่ามีกุญแจกู้
$BlKeyOk = @()
if (-not $SysDir) {
    $SysDir = "$env:WINDIR\System32"
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $SysDir = "$env:WINDIR\Sysnative" }
}
$Active = Join-Path $SysDir 'CodeIntegrity\CIPolicies\Active'
$PolicyFile = Join-Path $Active "$PolicyId.cip"
$CiTool = Join-Path $SysDir 'CiTool.exe'
$StateFile = Join-Path "$BackupDir" 'appctl-state.json'
$pf = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$CanaryDir = Join-Path $pf 'SSJMUK\appctl'
$Canary = Join-Path $CanaryDir 'appctl-canary.exe'
$CanaryLike = '*' + (Split-Path $Canary -NoQualifier)

function Get-AgentId {
    $k = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent\client.keys'
    if (Test-Path -LiteralPath $k) { "$(Get-Content -LiteralPath $k -TotalCount 1 -ErrorAction SilentlyContinue)".Split(' ')[0] }
}
function Test-Target([string]$Id, [string[]]$List) { $List -contains '*' -or ($Id -and $List -contains $Id) }
# เหตุผลที่ไม่ให้ติดตั้ง (ว่าง = ให้) ; ฝั่งถอนไม่ผ่านด่านนี้ ถอนทั้งฟลีตด้วย '*' ได้เสมอ
function Get-Refusal([string]$Id) {
    if ($AllFleet) { return }
    if ($InstallAgents -contains '*') { return 'star' }
    if ($PilotAgents -notcontains $Id) { return 'nonpilot' }
}
function Get-Os { $o = Get-CimInstance Win32_OperatingSystem; @{ Build = [int]$o.BuildNumber; Sku = [int]$o.OperatingSystemSKU; Boot = $o.LastBootUpTime; Type = [int]$o.ProductType } }
function Get-Sac { $v = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue).VerifiedAndReputablePolicyState; if ($null -eq $v) { 'na' } else { "$v" } }
function Get-BitLocker {
    try { $v = Get-CimInstance -Namespace 'root/cimv2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$env:SystemDrive'" -ErrorAction Stop; if ($v) { "$($v.ProtectionStatus)" } else { 'na' } } catch { 'na' }
}
function Get-WinRe { try { "$(([xml](Get-Content -LiteralPath (Join-Path $SysDir 'Recovery\ReAgent.xml') -Raw)).WindowsRE.InstallState.state)" } catch { 'na' } }
# Event 100 = เวลาบูตที่ Windows วัดเอง (ms) ; โหมด audit ไม่ใช้ cache ผลตรวจ จึงต้องเทียบก่อน / หลัง
function Get-BootSec {
    try {
        $e = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'; Id = 100 } -MaxEvents 1 -ErrorAction Stop
        "$([int]([double](Get-EventMap $e)['BootTime'] / 1000))"
    } catch { 'na' }
}
function Get-LogSize { [long](Get-WinEvent -ListLog $Log).MaximumSizeInBytes }
function Set-LogSize([long]$Bytes) { $null = & (Join-Path $SysDir 'wevtutil.exe') sl $Log "/ms:$Bytes"; if ($LASTEXITCODE) { throw "wevtutil $LASTEXITCODE" } }
function Get-LogOldest { (Get-WinEvent -LogName $Log -Oldest -MaxEvents 1 -ErrorAction SilentlyContinue).TimeCreated }
# ใหม่ -> เก่า ไม่เกิน $MaxRead : ส่วนที่ขาดคือช่วงต้น
function Get-CiEvents([int[]]$Id, [datetime]$Since) {
    try { @(Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = $Id; StartTime = $Since } -MaxEvents $MaxRead -ErrorAction Stop) }
    catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { @() } else { throw } }
}
function Get-EventMap($E) { $h = @{}; foreach ($d in ([xml]$E.ToXml()).Event.EventData.Data) { $h["$($d.Name)"] = "$($d.'#text')" }; $h }
function Test-CiTool { Test-Path -LiteralPath $CiTool }
# -json เสมอ: แบบข้อความอาจรอให้กดปุ่ม
function Invoke-CiTool([string[]]$A) {
    $o = & $CiTool @A '-json' | Out-String
    if ($LASTEXITCODE) { throw "citool $($A[0]) $LASTEXITCODE" }
    $o
}
function Start-Canary {
    $null = New-Item -ItemType Directory -Path $CanaryDir -Force
    # วางไฟล์ใหม่ทุกครั้ง: ไฟล์เดิมอาจยังอยู่ใน cache ของ Windows แล้วไม่ถูกตรวจซ้ำ
    Remove-Item -LiteralPath $Canary -Force -ErrorAction SilentlyContinue
    # ถูกบล็อก / คัดลอกไม่ได้ ต้องไปอ่าน log ต่อ ไม่งั้น BLOCKED= ไม่มีวันขึ้น
    try {
        Copy-Item -LiteralPath (Join-Path $SysDir 'choice.exe') -Destination $Canary
        $null = & $Canary '/?'
    } catch { $script:CanErr = $true }
}
# refresh ของ CiTool อาจยังไม่จบ -> ลองซ้ำ ; รอ restart อยู่ = ลองครั้งเดียว
function Test-Canary([int]$Tries) {
    foreach ($i in 1..$Tries) {
        $t = (Get-Date).AddSeconds(-1)
        Start-Canary; Start-Sleep -Seconds $CanaryWait
        if ((Read-Audit $t).Canary) { return $true }
    }
    $false
}
function Read-Time([string]$S) { [datetime]::Parse($S, [Globalization.CultureInfo]::InvariantCulture, 'RoundtripKind') }
# ไฟล์เสียต้องไม่ขวางการถอน
function Read-State { if (Test-Path -LiteralPath $StateFile) { $s = try { [IO.File]::ReadAllText($StateFile) | ConvertFrom-Json } catch { }; if ($s) { $s } else { $script:StBad = $true } } }
function Save-State($S) { $t = "$StateFile.tmp"; [IO.File]::WriteAllText($t, ($S | ConvertTo-Json)); Move-Item -LiteralPath $t -Destination $StateFile -Force }

# คืน byte ของ policy เฉพาะเมื่อเป็นชุดที่ตรวจแล้วและเป็น audit จริง
function Get-PolicyBytes([string]$B64 = $PolicyB64, [string]$Sha = $PolicySha) {
    $b = [Convert]::FromBase64String(($B64 -replace '\s'))
    $h = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)) -replace '-'
    if ($h -ne $Sha) { throw 'policy hash' }
    if ([guid]::new([byte[]]$b[4..19]) -ne [guid]$PolicyId) { throw 'policy id' }
    $opt = [BitConverter]::ToUInt32($b, 36)
    if (-not ($opt -band $AuditBit)) { throw 'policy not audit' }
    if ($opt -band $DynCodeBit) { throw 'policy dynamic code' }
    , $b
}
function Install-Policy([byte[]]$B) {
    if (Test-CiTool) {
        $t = Join-Path $BackupDir "$PolicyId.cip"
        [IO.File]::WriteAllBytes($t, $B)
        try { $null = Invoke-CiTool @('-up', $t) } finally { Remove-Item -LiteralPath $t -Force -ErrorAction SilentlyContinue }
    } else {
        $null = New-Item -ItemType Directory -Path $Active -Force
        [IO.File]::WriteAllBytes($PolicyFile, $B)
    }
    if (-not (Test-Path -LiteralPath $PolicyFile)) { throw 'policy file not written' }
}
# policy ของเราใน CiTool (ว่าง = ไม่มี) ; อ่านรายการไม่ได้ / ไม่แน่ใจว่าเป็นของเรา = หยุด
function Get-OurPolicy {
    $r = Invoke-CiTool @('-lp') | ConvertFrom-Json
    if ($r.OperationResult -or $null -eq $r.Policies) { throw 'citool list' }
    $p = @($r.Policies | Where-Object { [guid]$_.PolicyID -eq [guid]$PolicyId })
    if ($p.Count -gt 1 -or @($p | Where-Object { $_.IsSystemPolicy -isnot [bool] -or $_.IsSystemPolicy }).Count) { throw 'policy ownership' }
    $p
}
function Get-ListState { if (-not (Test-CiTool)) { return 'na' }; try { $null = Get-OurPolicy; 'ok' } catch { 'err' } }
# คืน $true เมื่อมีอะไรให้ถอนจริง ; ไฟล์หายแต่ยังทำงานอยู่ใน Windows ก็ต้องถอน
function Remove-Policy {
    if ((Test-CiTool) -and (Get-OurPolicy)) {
        # ไฟล์หายไปก่อนแล้ว -rp อาจฟ้องว่าไม่พบ : ไม่มีอะไรให้ลบอีก ผู้เรียกตรวจต่อว่าหายจริงไหม
        try { $null = Invoke-CiTool @('-rp', $PolicyId) } catch { if (Test-Path -LiteralPath $PolicyFile) { throw } }
        return $true
    }
    # ไม่อยู่ในรายการแต่มีไฟล์ = จะถูกโหลดตอนบูตหน้า
    if (-not (Test-Path -LiteralPath $PolicyFile)) { return $false }
    $b = [IO.File]::ReadAllBytes($PolicyFile)
    if ($b.Length -ge 20 -and [guid]::new([byte[]]$b[4..19]) -ne [guid]$PolicyId) { throw 'policy ownership' }
    Remove-Item -LiteralPath $PolicyFile -Force
    $true
}
function Test-Ours($H) { ($H['PolicyGUID'] -and [guid]$H['PolicyGUID'] -eq [guid]$PolicyId) -or $H['PolicyName'] -eq $PolicyName }

function Format-Span([datetime]$From, [datetime]$To) { $c = [Globalization.CultureInfo]::InvariantCulture; $From.ToString('MMdd\THHmm', $c) + '-' + $To.ToString('MMdd\THHmm', $c) }

# นับ 3076 ของ policy เรา แยกผู้ผลิตจาก 3089 ที่ ActivityId เดียวกัน (3076 ไม่มีชื่อผู้เซ็น)
# อ่านไม่ครบ: Cut = $true และ Miss = เวลาของ event เก่าสุดที่อ่านถึง (ก่อนหน้านั้นไม่ได้อ่าน)
function Read-Audit([datetime]$Since, [datetime]$Until = [datetime]::MaxValue) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = @{ Cut = $false; Miss = $null; CutV = $false; N = 0; Canary = $false; Blocked = 0; V = @{} }
    $ours = @{}
    # แยกดึง: 3076 ที่ท่วมต้องไม่ดันการบล็อกจริง (3077) ตกขอบ
    foreach ($i in 3077, 3076) {
        $ev = @(Get-CiEvents @($i) $Since); $cut = $ev.Count -ge $MaxRead; $low = $Until
        foreach ($e in $ev) {
            if ($sw.Elapsed.TotalSeconds -gt $ReadBudget) { $cut = $true; break }
            if ($e.TimeCreated -ge $Until) { continue }
            $low = $e.TimeCreated
            $h = Get-EventMap $e
            if (-not (Test-Ours $h)) { continue }
            if ($i -eq 3077) { $r.Blocked++ }
            if ($h['File Name'] -like $CanaryLike) { $r.Canary = $true; continue }
            $r.N++; $k = "$($e.ActivityId)"; $ours[$k] = 1 + [int]$ours[$k]
        }
        if ($cut) { $r.Cut = $true; if (-not $r.Miss -or $low -gt $r.Miss) { $r.Miss = $low } }
    }
    if (-not $ours.Count) { return $r }
    $who = @{}
    $ev = @(Get-CiEvents @(3089) $Since); $cut = $ev.Count -ge $MaxRead
    foreach ($e in $ev) {
        $k = "$($e.ActivityId)"
        if (-not $k -or -not $ours.ContainsKey($k)) { continue }
        if ($sw.Elapsed.TotalSeconds -gt 2 * $ReadBudget) { $cut = $true; break }
        $p = (Get-EventMap $e)['PublisherName']
        if ($p -and $Vendors.ContainsKey($p)) { $who[$k] = $Vendors[$p] }
    }
    $r.CutV = $cut -and $who.Count -lt $ours.Count
    foreach ($k in $ours.Keys) { $c = if ($who[$k]) { $who[$k] } else { 'unk' }; $r.V[$c] = $ours[$k] + [int]$r.V[$c] }
    $r
}
function Get-SkipReason($Os) {
    if ($Os.Type -ne 1) { return 'server' }
    if ($Os.Build -lt $MinBuild) { return 'build' }
    # Smart App Control เข้มกว่าของเราและเปิดคืนยาก -> ไม่เสี่ยงให้ Windows ปิดมันเพราะเห็น policy ขององค์กร
    if ((Get-Sac) -in '1', '2') { return 'sac' }
    if (@(Get-ChildItem -LiteralPath $Active -Filter '*.cip' -ErrorAction SilentlyContinue).Count -ge $MaxPolicies) { return 'count' }
    if ((Get-BitLocker) -ne '0' -and $BlKeyOk -notcontains "$(Get-AgentId)") { return 'blkey' }
    # อ่านรายการไม่ได้ = ถอนไม่ได้ -> ไม่วาง
    if ((Get-ListState) -eq 'err') { return 'list' }
}
function Invoke-Main {
    $id = "$(Get-AgentId)"; $os = Get-Os; $now = Get-Date; $rc = 0
    $st = Read-State; $has = Test-Path -LiteralPath $PolicyFile
    $mode = 'report'; $note = ''; $pol = if ($has) { 'active' } else { 'none' }; $can = '-'; $a = @{ N = 0; V = @{}; Blocked = 0 }; $gap = 0
    if (Test-Target $id $UndoAgents) {
        $mode = 'undo'
        # ก่อน 24H2 policy ที่ถอนแล้วยังทำงานจนกว่าจะ restart -> จดเวลาถอนไว้เทียบเวลาบูต ระหว่างรอไม่สั่งถอนซ้ำ
        $live = $os.Build -ge 26100
        $wait = -not $live -and -not $has -and $st -and $st.Undone -and $os.Boot -lt (Read-Time $st.Undone)
        $did = -not $wait -and (Remove-Policy)
        # ไม่มี CiTool ให้ถาม + เราเคยวาง + ไฟล์หายเอง = อาจยังทำงานอยู่ จนกว่าจะ restart
        if (-not $wait -and -not $did -and -not (Test-CiTool) -and $st -and $st.Installed) { $did = $true }
        # state เสีย = ไม่รู้ว่าถอนไปแล้วหรือยัง ก่อน 24H2 ห้ามรายงาน gone จนกว่าจะ restart
        if ($script:StBad -and -not $live) { $did = $true }
        # คืนขนาด log ไม่ได้ = รายงาน แต่ห้ามทำให้การถอนค้าง
        if ($st -and $st.OldLogBytes) { try { Set-LogSize ([long]$st.OldLogBytes) } catch { $note += ' logsize=fail' } }
        Remove-Item -LiteralPath $CanaryDir -Recurse -Force -ErrorAction SilentlyContinue
        if ($did -and -not $live) { Save-State ([pscustomobject]@{ Undone = $now.ToString('o') }); $wait = $true }
        # restart หลังถอนครั้งก่อนแล้วยังมีให้ถอนอีก = ถอนไม่ขึ้นหรือมีอะไรวางกลับ ห้ามขึ้น pending เงียบ ๆ ทุกวัน
        if ($did -and -not $live -and $st -and $st.Undone) { $note += ' listed=1'; $rc = 3 }
        if ($wait) { $pol = 'pending' }
        elseif ($did -and (Test-CiTool) -and (Get-OurPolicy)) { $pol = 'pending'; $note += ' listed=1'; $rc = 3 }
        else { $pol = 'gone'; Remove-Item -LiteralPath $StateFile -Force -ErrorAction SilentlyContinue }
    } elseif ((Test-Target $id $InstallAgents) -and ($no = Get-Refusal $id)) {
        $mode = "skip-$no"; $rc = 2
    } elseif (Test-Target $id $InstallAgents) {
        $mode = 'audit'
        $b = Get-PolicyBytes
        if ($st -and -not $st.Installed) { $st = $null }
        $same = $has -and (Get-FileHash -LiteralPath $PolicyFile).Hash -eq $PolicySha
        if (-not $same) {
            $why = Get-SkipReason $os
            if ($why) { $mode = "skip-$why"; $rc = 2 }
            else {
                if ($st -and $st.Placed -and -not $has) { $rc = 4 }
                $old = if ($st) { [long]$st.OldLogBytes } else { Get-LogSize }
                # จดค่าเดิมก่อนแก้ ; วางไม่สำเร็จยังถอนคืนได้
                $last = if ($st) { $st.LastRead } else { $now.ToString('o') }
                $from = $null; if ($st) { $from = $st.ReadFrom }
                $st = [pscustomobject]@{ Installed = $now.ToString('o'); OldLogBytes = $old; LastRead = $last; ReadFrom = $from; Placed = $false }
                Save-State $st
                if ($old -lt $LogBytes) { Set-LogSize $LogBytes }
                Install-Policy $b
                # จดหลังวางสำเร็จเท่านั้น: วางไม่สำเร็จต้องไม่กลายเป็น "มีคนลบ" ในวันถัดไป
                $st.Placed = $true; Save-State $st
            }
        }
        if (-not $rc -or $rc -eq 4) {
            if (-not $st) { $st = [pscustomobject]@{ Installed = $now.ToString('o'); OldLogBytes = $DefaultLogBytes; LastRead = $now.ToString('o'); ReadFrom = $null; Placed = $true } }
            $can = if (Test-Canary $(if (Test-CiTool) { 5 } else { 1 })) { '1' } else { '0' }
            $since = Read-Time $st.LastRead
            $oldest = Get-LogOldest
            if ($oldest -and $oldest -gt $since) { $gap = [int][Math]::Ceiling(($oldest - $since).TotalHours) }
            # เลื่อน LastRead ก่อนอ่าน: ถูกตัดกลางคัน พรุ่งนี้ไม่ติดที่เดิม และ ReadFrom ที่ค้างอยู่บอกช่วงที่ไม่ได้อ่าน
            $miss = @(if ($st.ReadFrom) { Format-Span (Read-Time $st.ReadFrom) $since })
            if (-not $st.ReadFrom) { $st.ReadFrom = $st.LastRead }; $st.LastRead = $now.ToString('o'); Save-State $st
            $a = Read-Audit $since $now   # ช่วง [ครั้งก่อน, ตอนนี้) = ไม่ตกหล่น ไม่นับซ้ำ
            $done = Read-Time $st.Installed
            $pol = if ($can -eq '1') { 'active' } elseif ($os.Boot -gt $done -or (Test-CiTool)) { 'dead' } else { 'pending' }
            if ($rc -eq 4) { $pol = 'lost' } elseif ($pol -eq 'dead') { $rc = 3 }
            if ($a.Blocked) { $rc = 5 }
            if ($a.Cut) { $miss += Format-Span $since $a.Miss }
            if ($miss) { $note += " cut=1 miss=$($miss -join ',')" }
            if ($a.CutV) { $note += ' cutv=1' }
            $st.ReadFrom = $null; Save-State $st
        }
    }
    $oldest = Get-LogOldest
    $lh = if ($oldest) { [int](($now - $oldest).TotalHours) } else { 'na' }
    $v = if ($a.V.Count) { ($a.V.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name):$($_.Value)" }) -join ',' } else { '-' }
    if ($script:StBad) { $note += ' state=bad' }; if ($script:CanErr) { $note += ' canerr=1' }
    if ($a.Blocked) { $note = " BLOCKED=$($a.Blocked)$note" }
    $txt = "m=$mode os=$($os.Build) sku=$($os.Sku) ci=$([int](Test-CiTool)) pol=$pol can=$can n=$($a.N) v=$v$note log=$lh gap=$gap sac=$(Get-Sac) bl=$(Get-BitLocker) re=$(Get-WinRe) boot=$(Get-BootSec) lp=$(Get-ListState)"
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $txt
    $rc
}

if ($LibOnly) { return }
try { exit (Invoke-Main) } catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber) $("$($_.Exception.Message)" -replace '[^\x20-\x7e]|[A-Za-z]:\\\S*', '' -replace '^(.{60}).*', '$1')"
    exit 1
}
