<#
ถอน ReasonLabs RAV ด้วยตัวถอนของผู้ผลิตเอง (user อนุมัติ 25 ธ.ค. 69 ; RUN-QUEUE R-20261225-4) ; เครื่องนำร่อง = $Pilot
- ย้ายโฟลเดอร์แบบ 20261228-pup-remove.ps1 ไม่ได้: service เป็นแบบ LaunchProtected 3 (SYSTEM หยุด / ลบไม่ได้) ต้องให้ตัวถอนของมันทำ
- /uninstall : ทะเบียนถอนของเครื่องเราใช้ตัวเลือกนี้ และมีผู้ใช้รายงานว่าได้ exit 0 กับรุ่น 7.7.12 ; ไม่มีเอกสารผู้ผลิต และไม่รู้ว่าทำงานแบบ SYSTEM ได้ไหม
  -> ทีละเครื่องก่อน ; เปิดหน้าต่างรอคลิก = หมดเวลาแล้วปิดตัวถอน (เฉพาะเมื่อยังไม่มีอะไรถูกถอน)
- hold = ไม่แตะเลย: Defender ไม่ได้ป้องกันอยู่ (ถอนแล้วเครื่องไม่มีตัวป้องกัน) , ตัวถอนไม่ใช่ของผู้ผลิต
ย้อนกลับ: ไม่มี (ต้องติดตั้งใหม่) ; รายการ service ก่อนถอนอยู่ใน rvoff\before.csv
ผล: rc = exit ของตัวถอน (6 = หา Stub.exe รุ่นตรงกันไม่เจอ ; wait = หมดเวลา ปิดแล้ว ; busy = หมดเวลาแต่ถอนไปบางส่วน ปล่อยให้ทำต่อ) , t = วินาที ,
     un / stub = รุ่นตัวถอน / รุ่น Stub ที่มี , win = มีหน้าต่างรอไหม , svc = service ก่อน>หลัง , left = service:process:โฟลเดอร์ ที่เหลือ ,
     wd = Defender หลังถอน (1 = ป้องกันอยู่) , dns = การ์ดเครือข่ายที่ชี้ DNS เข้าเครื่อง , net = แปลงชื่อเว็บได้
exit: 0 ถอนครบ + Defender ทำงาน + เน็ตใช้ได้ ; 2 ยังไม่ครบ / hold ; 1 error
#>
param([string]$ResultPath, [string]$BackupDir, [switch]$LibOnly)
$ErrorActionPreference = 'Stop'
$Pilot = , '151'
$Dir = Join-Path $env:ProgramFiles 'ReasonLabs'
# client-hygiene ตัดที่ 300 วินาที
$WaitSec = 200
$SettleSec = 40

function Get-AgentId {
    $f = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent\client.keys'
    if ("$(Get-Content -LiteralPath $f -TotalCount 1 -ErrorAction SilentlyContinue)" -match '^\s*(\d{3,})\s') { $Matches[1] }
}
function Get-RvSvc { @(Get-CimInstance Win32_BaseService -Property Name, State, StartMode, PathName | Where-Object { $_.PathName -match '\\ReasonLabs\\' -or $_.Name -match '^rs(Dwf|nf|Kernel|Elam|Cam)' } | Select-Object Name, State, StartMode, PathName) }
function Get-RvProc { @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith("$Dir\", [StringComparison]::OrdinalIgnoreCase) }) }
function Test-Defender {
    try { $m = Get-MpComputerStatus -ErrorAction Stop; [bool]($m.AntivirusEnabled -and $m.RealTimeProtectionEnabled -and $m.AMRunningMode -eq 'Normal' -and $m.AntivirusSignatureAge -le 7) } catch { $false }
}
function Test-Signer([string]$F) {
    $s = Get-AuthenticodeSignature -LiteralPath $F
    "$($s.Status)" -eq 'Valid' -and $s.SignerCertificate.Subject -match '(?i)(^|, )(CN|O)="?Reason (Cybersecurity|Software)'
}
function Test-Link([string]$F) {
    for ($p = $F; $p -and $p.Length -gt 3; $p = Split-Path $p) { if ((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return $true } }
    $false
}
function Get-DnsLoop { @(Get-DnsClientServerAddress -ErrorAction SilentlyContinue | Where-Object { @($_.ServerAddresses | Where-Object { $_ -match '^(127\.|::1$)' }).Count }).Count }
function Test-Net {
    Clear-DnsClientCache -ErrorAction SilentlyContinue
    try { [bool][Net.Dns]::GetHostAddresses('www.msftconnecttest.com').Count } catch { $false }
}
function Get-Ver([string]$T) { $x = $T -replace '[^0-9.]'; if ($x) { $x.Substring(0, [Math]::Min(12, $x.Length)) } else { '-' } }
# ตัวถอน + ลูกหลานที่มันเปิด (Stub) ; ไม่ใช้ชื่อ เพราะโปรแกรมตัวจริงก็อยู่โฟลเดอร์เดียวกัน
function Get-Tree([int]$Root) {
    $all = @(Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId)
    $ids = @($Root)
    for ($n = 0; $n -ne $ids.Count) { $n = $ids.Count; $ids = @($ids + @($all | Where-Object { $_.ParentProcessId -in $ids } | ForEach-Object { [int]$_.ProcessId }) | Select-Object -Unique) }
    $ids
}
function Write-Result([string]$T) { Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $T }

function Invoke-Rv {
    $id = Get-AgentId
    if (-not $id) { Write-Result 'no-id'; return 2 }
    if ($id -notin $Pilot) { Write-Result 'no-plan'; return 0 }
    $exe = Join-Path $Dir 'EPP\Uninstall.exe'
    $has = Test-Path -LiteralPath $exe
    $before = @(Get-RvSvc)
    if (-not $has -and -not $before) {
        if (Test-Defender) { Write-Result 'not-found wd=1'; return 0 }
        Write-Result 'not-found wd=0'; return 2
    }
    if (-not (Test-Defender)) { Write-Result 'hold=defender'; return 2 }
    if (-not $has) { Write-Result "hold=no-uninstaller svc=$($before.Count)"; return 2 }
    if ((Test-Link $exe) -or -not (Test-Signer $exe)) { Write-Result 'hold=signer'; return 2 }

    $bck = Join-Path $BackupDir 'rvoff'
    $null = New-Item -ItemType Directory -Path $bck -Force
    if (-not (Test-Path -LiteralPath "$bck\before.csv")) { $before | Export-Csv -LiteralPath "$bck\before.csv" -NoTypeInformation -Encoding UTF8 }
    $un = Get-Ver "$((Get-Item -LiteralPath $exe).VersionInfo.FileVersion)"
    $stub = @(Get-ChildItem -LiteralPath (Join-Path $Dir 'Common\Stub') -Directory -ErrorAction SilentlyContinue | ForEach-Object { Get-Ver $_.Name }) -join '+'
    Write-Result "started un=$un stub=$stub"   # ถูกตัดกลางคันก็ยังรู้ว่าเริ่มแล้ว

    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath $exe -ArgumentList '/uninstall' -PassThru
    $null = $p.Handle
    $win = 0
    if ($p.WaitForExit($WaitSec * 1000)) { $rc = "$($p.ExitCode)" } else {
        $tree = @(Get-Tree $p.Id)
        $win = @(Get-Process -Id $tree -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 }).Count
        if (@(Get-RvSvc).Count -lt $before.Count) { $rc = 'busy' } else {
            $rc = 'wait'
            foreach ($i in $tree) { Stop-Process -Id $i -Force -ErrorAction SilentlyContinue }
        }
    }
    # ตัวถอนอาจส่งงานต่อให้ process อื่นแล้วจบเอง
    if ($rc -eq '0') { $end = $sw.Elapsed.TotalSeconds + $SettleSec; while (@(Get-RvSvc).Count -and $sw.Elapsed.TotalSeconds -lt $end) { Start-Sleep -Seconds 2 } }
    $after = @(Get-RvSvc); $proc = @(Get-RvProc).Count; $d = [int](Test-Path -LiteralPath $Dir)
    $wd = Test-Defender; $net = Test-Net
    Write-Result ("rc=$rc t=$([int]$sw.Elapsed.TotalSeconds) un=$un stub=$stub win=$win svc=$($before.Count)>$($after.Count) left=$($after.Count):${proc}:$d wd=$([int]$wd) dns=$(Get-DnsLoop) net=$([int]$net)")
    if ($after.Count -or $proc -or -not $wd -or -not $net) { return 2 }
    0
}
if ($LibOnly) { return }
try { exit (Invoke-Rv) } catch { Write-Result "error line $($_.InvocationInfo.ScriptLineNumber)"; exit 1 }
