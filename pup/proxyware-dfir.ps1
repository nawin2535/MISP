<#
=====================================================================
 proxyware-dfir.ps1 v1 - CSOC-SSJ triage + เก็บหลักฐาน + verify proxyware (READ-ONLY)
 Infatica P2B / Bright Data SDK (luminati) และโปรแกรมที่พามา (FormatFactory)
---------------------------------------------------------------------
 อ่านอย่างเดียว ไม่ลบ/ไม่แก้อะไร - การถอนใช้ proxyware-remove.ps1
 ต้องมี proxyware-common.ps1 + pup-common.ps1 ในโฟลเดอร์เดียวกัน
 Run as Administrator (Windows PowerShell 64-bit):
   powershell -NoProfile -ExecutionPolicy Bypass -File C:\CSOC-DFIR\tools\proxyware-dfir.ps1
   powershell -NoProfile -ExecutionPolicy Bypass -File C:\CSOC-DFIR\tools\proxyware-dfir.ps1 -Mode Verify
   (Verify หลัง Restart เท่านั้น - ต้องได้ VERDICT : CLEAN)
 network: ดูตาราง TCP ทุก ~5 วิ (Triage 120 วิ / Verify 60 วิ) จับได้ทั้ง connection ที่ FW บล็อก (SynSent)
   _net.csv = 1 แถวต่อ (process, ปลายทาง, สถานะ) ไม่ว่าจะยิงกี่หมื่นครั้ง สูงสุด 500 แถว -> ไม่เต็มเครื่อง
 ผลลัพธ์: C:\CSOC-DFIR\<HOST>\pxdfir-<Mode>_<ts>.log / .transcript.txt / _ioc.csv / _net.csv
=====================================================================
#>
param(
  [ValidateSet('Triage', 'Verify')][string]$Mode = 'Triage',
  [ValidateRange(0, 3600)][int]$WatchSeconds,   # ไม่ใส่ = Triage 120 / Verify 60 ; 0 = ไม่ดู network
  [string[]]$WatchIp,                           # ไม่ใส่ = IoC ของเคส ต.ค. 69 (proxyware-common.ps1)
  [string]$OutDir = 'C:\CSOC-DFIR',
  [string]$ScanRoot,                            # smoke test เท่านั้น: สแกน folder นี้แทน Program Files/ProgramData/AppData
  [switch]$SkipAdminCheck                       # smoke test เท่านั้น - ผลไม่ครบ
)
$ErrorActionPreference = 'SilentlyContinue'
. (Join-Path $PSScriptRoot 'proxyware-common.ps1')
if ($ScanRoot) { $Script:PxScanRoot = $ScanRoot }
if (-not $PSBoundParameters.ContainsKey('WatchSeconds')) { $WatchSeconds = if ($Mode -eq 'Verify') { 60 } else { 120 } }
if (-not $WatchIp) { $WatchIp = $Script:PxWatchIp }
Initialize-PupCase -OutDir $OutDir -Tag "pxdfir-$Mode" -SkipAdminCheck:$SkipAdminCheck

# =====================================================================
Write-PupHeader '0. CONTEXT - ผู้ใช้ / AV / agent ของ SOC'
$null = Test-PupUserContext
$av = Get-PupAvState
foreach ($p in $av.Wsc) { Write-PupLog ('AV ใน Security Center : {0} enabled={1}' -f $p.Name, $p.Enabled) }
if ($av.Mp -and $av.Mp.AntivirusEnabled) {
  $pua = (Get-MpPreference).PUAProtection
  if ($pua -eq 1) { Write-PupOk 'Defender PUA protection = 1 (บล็อกโปรแกรมพ่วง proxyware ตอนติดตั้ง)' }
  else { Add-PupWarn "Defender PUA protection = $pua (0=ปิด 2=audit) - เปิดเป็น 1 กันติดซ้ำ" } }
foreach ($svc in 'WazuhSvc', 'Sysmon*') {
  $s = Get-Service -Name $svc | Select-Object -First 1
  if (-not $s) { Add-PupWarn "service $svc ไม่มี = เครื่องนอก fleet (SOC มองไม่เห็น) -> ลงเข้า fleet หลังปิดเคส (หน้า 15)" }
  elseif ($s.Status -ne 'Running') { Add-PupWarn "service $($s.Name) = $($s.Status)" } else { Write-PupOk "service $($s.Name) = Running" } }

# =====================================================================
Write-PupHeader '1. PROXYWARE - process / task / service / Run / โปรแกรม / folder / firewall'
$st = Get-PxState
foreach ($i in $st.Items) { Add-PupResidue ('[{0}] {1} : {2} | {3}' -f $i.Family, $i.Kind, $i.Where, $i.Detail) }
foreach ($h in $st.HostOnly) { Add-PupWarn ('{0} {1} ติดตั้งอยู่แต่ไม่พบ SDK - รุ่นใหม่พ่วง proxyware มา ห้ามอัปเดต แนะนำโปรแกรมอื่นแทน' -f $h.DisplayName, $h.DisplayVersion) }
$fams = @($st.Items | ForEach-Object { $_.Family } | Sort-Object -Unique)
if (-not $st.Items.Count) { Write-PupOk 'ไม่พบ proxyware ที่รู้จัก (Infatica / Bright Data)' }

# =====================================================================
Write-PupHeader '2. ORIGIN - ติดมาเมื่อไร / ใครสั่งรัน / มากับอะไร'
foreach ($f in $fams) {
  foreach ($i in @($st.Items | Where-Object { $_.Family -eq $f -and $_.Kind -eq 'process' })) {
    Write-PupLog ('[{0}] {1} ถูกสั่งรันโดย {2}' -f $f, $i.Where, ($i.Detail -replace '^pid=\d+ parent=', '' -replace ' \| cmd=.*$', '')) 'Cyan' }
  foreach ($i in @($st.Items | Where-Object { $_.Family -eq $f -and $_.Kind -eq 'host' })) { Write-PupLog "[$f] โปรแกรมที่พามา (host) = $($i.Where) $($i.Detail)" 'Cyan' }
  $t = Get-PxInstallTime $st.Items $f
  if (-not $t) { Write-PupLog "[$f] หาเวลาติดตั้งไม่ได้ (ไม่มี folder ของมัน)"; continue }
  Write-PupLog ('[{0}] เวลาติดตั้งโดยประมาณ (folder ถูกสร้าง) = {1:s}' -f $f, $t) 'Cyan'
  $o = @(Find-PxOrigin $t | Where-Object { (Get-PxFamily $_.What) -ne $f } | Sort-Object When)
  foreach ($r in $o) { Write-PupLog ('        ORIGIN? {0} {1} {2}' -f $r.When, $r.Kind, $r.What) }
  if (-not $o.Count) { Write-PupLog '        ไม่พบโปรแกรม/ไฟล์ติดตั้งช่วง +-2 วัน (ไฟล์ติดตั้งอาจถูกลบแล้ว) - ถาม user ว่าช่วงนั้นลงอะไร' } }

# =====================================================================
Write-PupHeader "3. NETWORK - ดูตาราง TCP $WatchSeconds วิ (ทุก ~5 วิ): ปลายทางเฝ้าดู + ทุก connection ของ proxyware"
$netCsv = "$($Script:PupBase)_net.csv"
if ($WatchSeconds -gt 0) {
  Write-PupLog ('ปลายทางเฝ้าดู : ' + ($WatchIp -join ', '))
  $net = @(Watch-PxNetwork -Seconds $WatchSeconds -WatchIp $WatchIp -ProxyPid $st.Pids)
  $net | Export-Csv -LiteralPath $netCsv -NoTypeInformation -Encoding UTF8
  if (-not $net.Count) { Set-Content -LiteralPath $netCsv -Value '"Pid","Process","Family","Remote","Port","Hostname","State","Polls","First","Last","Path","SHA256"' -Encoding UTF8 }
  Write-PxNetSummary $net $WatchIp -Verify:($Mode -eq 'Verify')
} else { Write-PupLog 'ข้าม (-WatchSeconds 0)' }

# =====================================================================
Write-PupHeader '4. IOC HASH (เก็บก่อนลบ) - ส่ง SOC ลง MISP'
$ioc = @(Get-PxIocRows $st.Items)
$iocCsv = "$($Script:PupBase)_ioc.csv"
$ioc | Export-Csv -LiteralPath $iocCsv -NoTypeInformation -Encoding UTF8
if (-not $ioc.Count) { Set-Content -LiteralPath $iocCsv -Value '"SHA256","File","Family","Signer","Status","Size","Created","Modified","Path"' -Encoding UTF8 }
Write-PupLog "hashed files : $($ioc.Count)"
foreach ($r in @($ioc | Select-Object -First 30)) { Write-PupLog ('        {0} {1} [{2} {3}]' -f $r.SHA256, $r.Path, $r.Signer, $r.Status) }

# =====================================================================
Write-PupHeader 'SUMMARY'
$nR = $Script:PupResidue.Count
$nW = $Script:PupWarn.Count
if ($Mode -eq 'Verify') {
  $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
  $lastApply = Get-ChildItem -LiteralPath $Script:PupCaseDir -Filter 'pxremove-APPLY_*.log' | Sort-Object LastWriteTime | Select-Object -Last 1
  if ($lastApply -and $lastApply.LastWriteTime -gt $boot) { Add-PupWarn "ยังไม่ได้ Restart หลัง $($lastApply.Name) - Verify ก่อน Restart เห็น RESIDUE เป็นเรื่องปกติ" }
  if ($nR -eq 0) { Write-PupLog "VERDICT : CLEAN (warn $($Script:PupWarn.Count) ข้อ - อ่านด้วยตา ไม่บล็อกการปิดเคส)" 'Green' }
  else { Write-PupLog "VERDICT : RESIDUE ($nR ข้อ) - ดูบรรทัด RESIDUE ด้านบน แล้วรัน proxyware-remove.ps1 -Apply ซ้ำ" 'Red' }
  $summary = "VERDICT $(if ($nR) { 'RESIDUE' } else { 'CLEAN' }) residue=$nR warn=$nW"
} else {
  $famText = if ($fams.Count) { $fams -join ',' } else { 'none' }
  Write-PupLog ('family = {0} | residue {1} | warn {2} | ioc {3}' -f $famText, $nR, $nW, $ioc.Count) 'Cyan'
  if ($fams.Count) { Write-PupLog 'ถัดไป: proxyware-remove.ps1 (dry-run) -> อ่าน -> proxyware-remove.ps1 -Apply -> Restart -> proxyware-dfir.ps1 -Mode Verify' 'Yellow' }
  $summary = "family=$famText residue=$nR warn=$nW ioc=$($ioc.Count)"
}
Write-PupLog "IOC CSV : $iocCsv" 'Green'
if ($WatchSeconds -gt 0) { Write-PupLog "NET CSV : $netCsv" 'Green' }
Complete-PupCase $summary
if ($Mode -eq 'Verify' -and $nR) { exit 3 }
exit 0
