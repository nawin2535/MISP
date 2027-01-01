<#
ค่าพื้นฐานกลุ่ม 1 (gap N5): เรื่องที่ไม่กระทบงานเท่านั้น
  autorun = ไม่รันโปรแกรมจาก USB / แผ่น เอง (ผู้ใช้เห็น: หน้าต่างเด้งตอนเสียบ USB หายไป เปิดจาก File Explorer ได้ตามเดิม)
  audit   = บันทึกการสร้าง / แก้ scheduled task (Security 4698-4702) ; เคส 080 ฝังตัวทางนี้แล้วเรามองไม่เห็น
ผล 1 บรรทัด ASCII: <dry|fix|undo> autorun=<จำนวนค่าที่ยังไม่ตรง>/3 audit=<0-3 ก่อน>-><หลัง> ; 0 ปิด 1 success 2 failure 3 ทั้งคู่
  ev=<งานที่ถูกสร้าง 4698>/<งานที่ถูกแก้ 4702> ใน 24 ชม. ; ? = อ่าน log ไม่ได้ (ใช้ตัดสินว่า event มากเกินก่อนขยายทั้งฟลีตไหม)
ไม่อยู่ในกลุ่มนี้: LLMNR (เปิด \\ชื่อเครื่อง ในวงที่ไม่มี AD อาจไม่ได้) , LSA protection (ต้อง reboot + ลอง driver) , SMB signing / guest (share กลางและเครื่องสแกน)
ค่าเดิมเก็บใน BackupDir ครั้งแรกครั้งเดียว ; undo คืนตามนั้น (เดิมไม่มีค่า = ลบทิ้ง)
#>
param([string]$ResultPath, [string]$BackupDir, [string]$Root = 'HKLM:\SOFTWARE', [string]$AuditExe = "$env:SystemRoot\System32\auditpol.exe")
$ErrorActionPreference = 'Stop'
# '' = dry-run ; 'fix' ; 'undo' (เปลี่ยนหลัง user อนุมัติ แล้วค่อย pin SHA256 ใน $Actions)
$Mode = 'fix'
$Task = '{0CCE9227-69AE-11D9-BED3-505054503030}'    # Other Object Access Events ; ใช้ GUID เพราะชื่อเปลี่ยนตามภาษา Windows
$Values = @(
    @{ Key = "$Root\Microsoft\Windows\CurrentVersion\Policies\Explorer"; Name = 'NoDriveTypeAutoRun'; Want = 255 }
    @{ Key = "$Root\Microsoft\Windows\CurrentVersion\Policies\Explorer"; Name = 'NoAutorun'; Want = 1 }
    @{ Key = "$Root\Policies\Microsoft\Windows\Explorer"; Name = 'NoAutoplayfornonVolume'; Want = 1 }
)

# -1 = ไม่มีค่า (ค่าว่างกลายเป็น {} ใน JSON แล้ว undo ล้ม)
function Get-Value($V) {
    $x = if (Test-Path -LiteralPath $V.Key) { (Get-ItemProperty -LiteralPath $V.Key).($V.Name) }
    if ($null -eq $x) { -1 } else { [int]$x }
}

# อ่านจากไฟล์ /backup เพราะช่องสุดท้ายเป็นตัวเลข ; ข้อความจาก /get เปลี่ยนตามภาษา
function Get-Audit {
    $f = Join-Path $env:TEMP ("audit-{0}.csv" -f [guid]::NewGuid())
    try {
        & $AuditExe /backup "/file:$f" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol backup $LASTEXITCODE" }
        $line = @(Get-Content -LiteralPath $f | Where-Object { $_ -match [regex]::Escape($Task) })
        if ($line.Count -ne 1) { throw 'auditpol format' }
        [int](($line[0] -split ',')[-1])
    } finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
}

function Set-Audit([int]$N) {
    $s = if ($N -band 1) { 'enable' } else { 'disable' }
    $f = if ($N -band 2) { 'enable' } else { 'disable' }
    & $AuditExe /set "/subcategory:$Task" "/success:$s" "/failure:$f" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol set $LASTEXITCODE" }
}

function Get-EvCount([int]$Id) {
    try { @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $Id; StartTime = (Get-Date).AddDays(-1) } -ErrorAction Stop).Count }
    catch { if ("$($_.FullyQualifiedErrorId)" -like 'NoMatchingEventsFound*') { 0 } else { '?' } }
}

try {
    $save = Join-Path $BackupDir 'baseline-1.json'
    $before = Get-Audit
    if ($Mode -eq 'fix') {
        if (-not (Test-Path -LiteralPath $save)) {
            $old = @{ audit = $before; values = @($Values | ForEach-Object { @{ name = $_.Name; old = (Get-Value $_) } }) }
            $old | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $save -Encoding UTF8
        }
        foreach ($v in $Values) {
            if (-not (Test-Path -LiteralPath $v.Key)) { New-Item -Path $v.Key -Force | Out-Null }
            New-ItemProperty -LiteralPath $v.Key -Name $v.Name -Value $v.Want -PropertyType DWord -Force | Out-Null
        }
        Set-Audit ($before -bor 1)
    } elseif ($Mode -eq 'undo') {
        if (-not (Test-Path -LiteralPath $save)) { throw 'no backup' }
        $old = Get-Content -LiteralPath $save -Raw | ConvertFrom-Json
        foreach ($v in $Values) {
            $was = @($old.values | Where-Object { $_.name -eq $v.Name })[0].old
            if ($null -eq $was) { throw 'bad backup' }
            if ($was -ne -1) { New-ItemProperty -LiteralPath $v.Key -Name $v.Name -Value ([int]$was) -PropertyType DWord -Force | Out-Null }
            elseif ((Get-Value $v) -ne -1) { Remove-ItemProperty -LiteralPath $v.Key -Name $v.Name }
        }
        Set-Audit ([int]$old.audit)
    }
    $off = @($Values | Where-Object { (Get-Value $_) -ne $_.Want }).Count
    $now = Get-Audit
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value ('{0} autorun={1}/3 audit={2}->{3} ev={4}/{5}' -f $(if ($Mode) { $Mode } else { 'dry' }), $off, $before, $now, (Get-EvCount 4698), (Get-EvCount 4702))
    if ($Mode -eq 'fix' -and ($off -or -not ($now -band 1))) { exit 2 }
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
