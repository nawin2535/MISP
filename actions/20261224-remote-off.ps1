<#
ปิดโปรแกรมรีโมตที่ rmt1 พิสูจน์แล้วว่าไม่มีคนใช้ (นโยบาย N3: เหลือแค่ VNC ของหน่วยงาน) ; ปิดไม่ถอน = ย้อนได้
ผล 1 บรรทัด ASCII: <dry|fix|undo> ต่อโปรแกรม: off ปิดแล้ว / was ปิดอยู่ก่อนแล้ว / can (dry) จะปิด / use มีการต่อเข้าใน 90 วัน ไม่แตะ / fail ปิดไม่ลง
  ad AnyDesk ; tv TeamViewer ; uv UltraViewer ; td ToDesk ; rv Radmin VPN ; hm Hamachi ; cr Chrome Remote Desktop
$Plan มาจากผล rmt1 ที่คนอ่านแล้ว (ไม่ให้เครื่องตัดสินเองว่าไม่ได้ใช้: ToDesk / Chrome ไม่มี log ให้อ่าน) ; เครื่อง admin 011 014 015 ห้ามใส่
ปิด service แล้วผู้ใช้ยังเปิดโปรแกรมเองได้ (เป็น local admin) -> ต้องดู rmt1 รอบถัดไปว่า svc กลับมาเป็น R ไหม
#>
param([string]$ResultPath, [string]$BackupDir, [string]$Agent, [hashtable]$TestPlan, [string]$Root = '')
$ErrorActionPreference = 'Stop'
# '' = dry-run ; 'fix' = ปิด ; 'undo' = คืนค่าเดิมจาก BackupDir
$Mode = 'fix'
$Plan = @{
    # ผล rmt1 24 ธ.ค. 69 ; user อนุมัติ 24 ธ.ค. 69 ; 27 ธ.ค. 69 เอา 027 041 099 ออกตามที่ user สั่ง
    '033' = , 'tv'
    '034' = , 'ad'
    '036' = , 'ad'
    '038' = , 'ad'
    '042' = , 'tv'
    '044' = , 'ad'
    '051' = 'tv', 'uv'
    '053' = , 'uv'
    '082' = , 'uv'
    '085' = , 'uv'
    '107' = , 'ad'
    '114' = , 'ad'
    '115' = , 'tv'
    '117' = 'ad', 'uv'
    '118' = , 'tv'
    '136' = , 'ad'
    '146' = , 'tv'
    '147' = , 'tv'
    '153' = , 'ad'
    '156' = , 'tv'
    # CVE-2026-125690 ; user อนุมัติ 1 ม.ค. 70 ; 017 028 040 ยังไม่มีผล rmt1 -> Test-RecentUse กันเครื่องที่มีคนใช้
    '017' = , 'tv'
    '028' = , 'tv'
    '040' = , 'tv'
    '060' = , 'tv'
    '119' = , 'tv'
    '134' = , 'tv'
    '154' = , 'tv'
    '158' = , 'tv'
}
if ($TestPlan) { $Plan = $TestPlan }
$SvcOf = @{ ad = 'AnyDesk'; tv = 'TeamViewer'; uv = 'UltraViewService'; td = 'ToDesk_Service'; rv = 'RvControlSvc'; hm = 'Hamachi2Svc'; cr = 'chromoting' }
$Admin = '011', '014', '015'
$Base = if ($Root) { $Root } else { "$env:SystemDrive\" }

function Get-AgentId {
    if ($Agent) { return $Agent }
    foreach ($d in ${env:ProgramFiles(x86)}, $env:ProgramFiles) {
        $f = "$d\ossec-agent\client.keys"
        if (Test-Path -LiteralPath $f) { return ("$(Get-Content -LiteralPath $f -TotalCount 1)" -split ' ')[0] }
    }
}
# แผนอาจเก่ากว่าความจริงหลายวัน -> ดู log การต่อเข้าซ้ำก่อนปิด (ไฟล์ถูกเขียนใน 90 วัน = มีคนต่อเข้า)
function Test-RecentUse([string]$Tag) {
    $g = @{ ad = 'ProgramData\AnyDesk\connection_trace.txt', 'Users\*\AppData\Roaming\AnyDesk\connection_trace.txt'
        tv = , 'Program Files*\TeamViewer\Connections_incoming.txt' }[$Tag]
    foreach ($p in $g) {
        if (@(Get-ChildItem -Path (Join-Path $Base $p) -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-90) }).Count) { return $true }
    }
    return $false
}
function Get-Svc([string]$N) { Get-CimInstance Win32_Service -Filter "Name='$N'" -ErrorAction SilentlyContinue }

$step = 'id'
try {
    $id = Get-AgentId
    $out = New-Object System.Collections.Generic.List[string]
    $out.Add($(if ($Mode) { $Mode } else { 'dry' }))
    $bad = 0
    $tags = @(if ($id -and $id -notin $Admin) { $Plan[$id] })
    foreach ($t in $tags) {
        if (-not $t) { continue }
        $step = $t
        $s = Get-Svc $SvcOf[$t]
        if (-not $s) { $out.Add("$t=-"); continue }
        $save = Join-Path $BackupDir "svc-$t.txt"
        if ($Mode -eq 'undo') {
            if (Test-Path -LiteralPath $save) {
                $old = "$(Get-Content -LiteralPath $save -TotalCount 1)" -split ' '
                Set-Service -Name $s.Name -StartupType $(if ($old[0] -eq 'Auto') { 'Automatic' } else { 'Manual' })
                if ($old[1] -eq 'Running') { Start-Service -Name $s.Name }
                $out.Add("$t=back")
            } else { $out.Add("$t=nosave"); $bad++ }
            continue
        }
        if ($s.StartMode -eq 'Disabled' -and $s.State -ne 'Running') { $out.Add("$t=was"); continue }
        if (Test-RecentUse $t) { $out.Add("$t=use"); continue }
        if ($Mode -ne 'fix') { $out.Add("$t=can"); continue }
        if (-not (Test-Path -LiteralPath $save)) { Set-Content -LiteralPath $save -Encoding ascii -Value "$($s.StartMode) $($s.State)" }
        Set-Service -Name $s.Name -StartupType Disabled
        Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue
        $s = Get-Svc $SvcOf[$t]
        if ($s.StartMode -eq 'Disabled' -and $s.State -eq 'Stopped') { $out.Add("$t=off") } else { $out.Add("$t=fail"); $bad++ }
    }
    if ($out.Count -eq 1) { $out.Add('none') }
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value ($out -join ' ')
    if ($bad) { exit 2 }
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error $step line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
