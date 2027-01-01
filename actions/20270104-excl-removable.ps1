<#
เอาข้อยกเว้น Defender ของไดรฟ์ F: ออก (user อนุมัติ 1 ม.ค. 70) : เป็นตัวอักษรที่ USB ได้ เครื่องนี้เคยมีมัลแวร์ที่ลามทาง USB
- เอาออกเฉพาะ F: ทั้งไดรฟ์ ; ข้อยกเว้นอื่นไม่แตะ นับขึ้นการ์ดเท่านั้น
- hold (exit 2): ข้อยกเว้นมาจาก policy = ถอดที่เครื่องไม่อยู่ ; mp=off = Defender ไม่ทำงาน สั่งไม่ได้ รอรอบหน้า
ย้อนกลับ: -Mode undo (คืนเฉพาะค่าที่จดไว้ใน exclf\removed.txt)
ผล: f=<removed|none|removed-before|hold-policy|hold-mp|fail> dt=<ชนิดไดรฟ์ตอนนี้ 2 ถอดได้ 3 ในเครื่อง - ไม่มี> left=<ข้อยกเว้น path ที่เหลือ> rt=<ป้องกันทันที 1/0> sig=<อายุฐานข้อมูลไวรัส วัน>
#>
param([string]$ResultPath, [string]$BackupDir, [string]$Mode = 'fix', [string]$TestReg)
$ErrorActionPreference = 'Stop'
$Lm = if ($TestReg) { "$TestReg\LM" } else { 'Registry::HKEY_LOCAL_MACHINE' }
$Loc = "$Lm\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths"
$Pol = "$Lm\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths"
$Rx = '^[Ff]:\\?\*?$'

function Get-Names([string]$K) { $i = Get-Item -LiteralPath $K -ErrorAction SilentlyContinue; if ($i) { $i.GetValueNames() | Where-Object { $_ } } }
function Get-Mp {
    if ($TestReg) { return [pscustomobject]@{ RealTimeProtectionEnabled = $true; AntivirusSignatureAge = 1; AMServiceEnabled = -not (Test-Path -LiteralPath "$TestReg\off") } }
    try { Get-MpComputerStatus -ErrorAction Stop } catch { $null }
}
function Remove-Ex([string]$P) { if ($TestReg) { Remove-ItemProperty -LiteralPath $Loc -Name $P } else { Remove-MpPreference -ExclusionPath $P -ErrorAction Stop } }
function Add-Ex([string]$P) { if ($TestReg) { Set-ItemProperty -LiteralPath $Loc -Name $P -Value 0 } else { Add-MpPreference -ExclusionPath $P -ErrorAction Stop } }
function Write-Result([string]$Text) { Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $Text }

try {
    $Bck = Join-Path $BackupDir 'exclf'; $null = New-Item -ItemType Directory -Path $Bck -Force
    $Saved = "$Bck\removed.txt"
    $mp = Get-Mp
    $rc = 0
    if ($Mode -eq 'undo') {
        $n = 0
        foreach ($p in @(Get-Content -LiteralPath $Saved -Encoding UTF8 -ErrorAction SilentlyContinue | Where-Object { $_ -match $Rx })) { Add-Ex $p; $n++ }
        Write-Result "undo back=$n"; exit 0
    }
    $hit = @(Get-Names $Loc | Where-Object { $_ -match $Rx })
    if (@(Get-Names $Pol | Where-Object { $_ -match $Rx }).Count) { $f = 'hold-policy'; $rc = 2 }
    elseif (-not $hit.Count) { $f = if (Test-Path -LiteralPath $Saved) { 'removed-before' } else { 'none' } }
    elseif (-not ($mp -and $mp.AMServiceEnabled)) { $f = 'hold-mp'; $rc = 2 }
    else {
        Add-Content -LiteralPath $Saved -Encoding UTF8 -Value $hit
        foreach ($p in $hit) { Remove-Ex $p }
        # คำสั่งของ Defender ไม่แจ้งเมื่อถูกกัน จึงอ่านค่ากลับเสมอ
        if (@(Get-Names $Loc | Where-Object { $_ -match $Rx }).Count) { $f = 'fail'; $rc = 2 } else { $f = 'removed' }
    }
    $d = if ($TestReg) { $null } else { Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='F:'" -ErrorAction SilentlyContinue }
    $left = @(Get-Names $Loc).Count + @(Get-Names $Pol).Count
    Write-Result ('f={0} dt={1} left={2} rt={3} sig={4}' -f $f, $(if ($d) { $d.DriveType } else { '-' }), $left, $(if ($mp) { [int][bool]$mp.RealTimeProtectionEnabled } else { '?' }), $(if ($mp) { $mp.AntivirusSignatureAge } else { '?' }))
    exit $rc
} catch {
    Write-Result "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
