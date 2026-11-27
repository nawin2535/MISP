<#
=====================================================================
 proxyware-remove.ps1 v1 - CSOC-SSJ ถอน proxyware (Infatica P2B / Bright Data SDK) + โปรแกรมที่พามา
---------------------------------------------------------------------
 ค่าเริ่มต้น = DRY-RUN (บอกว่าจะทำอะไร ไม่แก้เครื่อง) ; ทำจริงต้องใส่ -Apply
 ก่อนลบ: zip sample / backup registry (.reg) / export task (.xml) ไว้ใน C:\CSOC-DFIR\<HOST>\
 ลำดับ: proxyware-dfir.ps1 (Triage) -> remove (dry-run) -> remove -Apply -> Restart (ห้าม Shut down)
        -> proxyware-dfir.ps1 -Mode Verify ; มี FAILED (ไฟล์ถูกล็อก) = Restart แล้ว -Apply ซ้ำ (รันซ้ำได้)
 ต้องมี proxyware-common.ps1 + pup-common.ps1 ในโฟลเดอร์เดียวกัน ; Run as Administrator
 task ฟลีต (SYSTEM ไม่มีคนกด) ใช้ -Apply -Unattended : ตัวถอนแบบเงียบเท่านั้น (msiexec / Inno / NSIS) ไม่รู้ชนิด = WARN
   powershell -NoProfile -ExecutionPolicy Bypass -File C:\CSOC-DFIR\tools\proxyware-remove.ps1
   powershell -NoProfile -ExecutionPolicy Bypass -File C:\CSOC-DFIR\tools\proxyware-remove.ps1 -Apply
=====================================================================
#>
param(
  [switch]$Apply,
  [switch]$KeepHostApp,     # ไม่ถอนโปรแกรมที่พามา (เช่น FormatFactory) - SDK อาจกลับมาตอนโปรแกรมอัปเดต
  [switch]$Unattended,      # task ฟลีต (SYSTEM): ตัวถอนแบบเงียบเท่านั้น ไม่รอคนกด ; ชนิดที่ไม่รู้ = WARN ทำทาง VNC
  [string]$OutDir = 'C:\CSOC-DFIR',
  [string]$ScanRoot,        # smoke test เท่านั้น
  [switch]$SkipAdminCheck   # smoke test เท่านั้น - ใช้คู่ -Apply ไม่ได้
)
if ($Apply -and ($SkipAdminCheck -or $ScanRoot)) { Write-Host '-SkipAdminCheck / -ScanRoot ใช้คู่ -Apply ไม่ได้' -ForegroundColor Red; exit 1 }
$ErrorActionPreference = 'Continue'
. (Join-Path $PSScriptRoot 'proxyware-common.ps1')
if ($ScanRoot) { $Script:PxScanRoot = $ScanRoot }
$Script:PxUnattended = [bool]$Unattended
$runMode = if ($Apply) { 'APPLY' } else { 'DRYRUN' }
Initialize-PupCase -OutDir $OutDir -Tag "pxremove-$runMode" -SkipAdminCheck:$SkipAdminCheck -Apply:$Apply
Write-PupLog "mode=$runMode keepHostApp=$KeepHostApp unattended=$Unattended"

Write-PupHeader '1. สำรวจ'
$st = Get-PxState
foreach ($i in $st.Items) { Write-PupLog ('        [{0}] {1} : {2} | {3}' -f $i.Family, $i.Kind, $i.Where, $i.Detail) }
if (-not $st.Items.Count) {
  Write-PupOk 'ไม่พบ proxyware - ไม่มีงาน'
  Complete-PupCase "mode=$runMode none"
  exit 0 }

Write-PupHeader '2. เก็บ sample ก่อนลบ (zip ลง samples\)'
$folders = @($st.Items | Where-Object { $_.Kind -eq 'folder' } | ForEach-Object { $_.Where })
$samples = @($folders) + @($st.Items | Where-Object { $_.Kind -eq 'hostfile' } | ForEach-Object { $_.Where })
# exe ของ process ที่อยู่นอก folder ที่ zip แล้ว (เช่นตัวที่ซ่อนอยู่ที่อื่น)
foreach ($i in @($st.Items | Where-Object { $_.Kind -eq 'process' -and $_.Where })) {
  $inside = @($folders | Where-Object { $i.Where.StartsWith($_ + '\', [StringComparison]::OrdinalIgnoreCase) }).Count
  if (-not $inside) { $samples += $i.Where } }
$samples = @($samples | Sort-Object -Unique)
if ($Script:PupApply) { foreach ($s in $samples) { Save-PupSample $s } }
else { foreach ($s in $samples) { Write-PupLog "DRY-RUN จะเก็บ sample: $s" 'DarkCyan' } }

Write-PupHeader '3. ตัวถอนของ proxyware แล้วตามด้วยโปรแกรมที่พามา (host)'
foreach ($i in @($st.Items | Where-Object { $_.Kind -eq 'uninstall' })) { Start-PxUninstaller $i.Ref }
foreach ($i in @($st.Items | Where-Object { $_.Kind -eq 'host' })) {
  if ($KeepHostApp) { Add-PupWarn "คง $($i.Where) ไว้ตาม -KeepHostApp - SDK อาจกลับมาเมื่อโปรแกรมอัปเดต ห้ามอัปเดตโปรแกรมนี้" }
  else { Start-PxUninstaller $i.Ref } }

Write-PupHeader '4. ล้างที่เหลือ: task -> service -> Run -> process -> folder -> ไฟล์ SDK ใน host -> firewall'
# ตัวถอนลบไปบางส่วนแล้ว และอาจเปิด process ใหม่ -> สำรวจใหม่ก่อนลบ
if ($Script:PupApply) {
  $Script:PupTaskCache = $null
  $st = Get-PxState }
Invoke-PxCleanup $st -KeepHostApp:$KeepHostApp

Write-PupHeader 'SUMMARY'
$c = $Script:Count
Write-PupLog ('dry-run จะทำ {0} | ทำแล้ว {1} | ล้มเหลว {2}' -f $c.would, $c.done, $c.fail) 'Cyan'
if ($c.fail) { Write-PupLog 'มี FAILED (ส่วนใหญ่ไฟล์ถูกล็อก) -> Restart แล้วรัน -Apply ซ้ำ' 'Yellow' }
if (-not $Script:PupApply) { Write-PupLog 'อ่านรายการ DRY-RUN ด้านบนให้ครบ แล้วรันซ้ำพร้อม -Apply' 'Yellow' }
else { Write-PupLog 'ถัดไป: Restart (ห้าม Shut down) -> proxyware-dfir.ps1 -Mode Verify (ต้องได้ VERDICT : CLEAN)' 'Yellow' }
Complete-PupCase ('mode={0} would={1} done={2} fail={3}' -f $runMode, $c.would, $c.done, $c.fail)
exit 0
