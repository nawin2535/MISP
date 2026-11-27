<#
=====================================================================
 pup-common.ps1 — ฟังก์ชันร่วมของ 360-pup-dfir.ps1 / 360-pup-remove.ps1 (CSOC-SSJ)
 ห้ามรันตรง: 2 script นั้น dot-source ไฟล์นี้ (ต้องอยู่โฟลเดอร์เดียวกัน)
 คู่มือ: admin-training หน้า 17
=====================================================================
#>
$Script:PupVersion = 'v3.1 2569-10-21'
$Script:PupResidue = New-Object System.Collections.Generic.List[string]
$Script:PupWarn    = New-Object System.Collections.Generic.List[string]
$Script:PupApply   = $false
$Script:PupPsMeta  = 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider'
$Script:PupKingsoftPath = '(?i)\\kingsoft\\|\\wps office\\|wpsoff~1'
$Script:PupInstallerPattern = '(?i)^(wps_|OperaSetup|OperaGXSetup|360TS|360TotalSecurity|Outbyte|Hola).*\.exe$'
$Script:PupBundleUninstall = '(?i)^(WPS Office|Kingsoft)|Opera Stable|Opera GX|Opera Browser|^Opera \d|^Hola|^Outbyte'
$Script:PupRunKeys = @(
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce')
$Script:Pup360MachineDirs = @(
  "${env:ProgramFiles(x86)}\360", "$env:ProgramFiles\360", "$env:ProgramData\360Quarant",
  "$env:ProgramData\360safe", "$env:ProgramData\360SD", "$env:ProgramData\360TotalSecurity")
$Script:Pup360UserDirs = @("$env:APPDATA\360safe", "$env:APPDATA\360TotalSecurity", "$env:APPDATA\h8n_360ts")
$Script:PupBundleMachineDirs = @(
  "$env:ProgramData\WPS", "${env:ProgramFiles(x86)}\Kingsoft", "$env:ProgramFiles\Hola", "${env:ProgramFiles(x86)}\Hola",
  "$env:ProgramFiles\Outbyte", "${env:ProgramFiles(x86)}\Outbyte", "$env:ProgramData\Outbyte")
# path ใต้ C:\Users\<คน> ที่เป็นร่องรอย PUP — ใช้ไล่ทุก profile ไม่ใช่แค่คนที่เปิด PowerShell
$Script:PupProfilePaths = @(
  'AppData\Local\Chromium\Update', 'AppData\Local\Programs\Opera', 'AppData\Local\Programs\Opera GX',
  'AppData\Local\Opera Software', 'AppData\Roaming\Opera Software', 'AppData\Local\Kingsoft', 'AppData\Roaming\Kingsoft',
  'WPS Cloud Files', 'WPS Cloud', 'AppData\Roaming\360safe', 'AppData\Roaming\360TotalSecurity', 'AppData\Roaming\h8n_360ts',
  'AppData\Roaming\Hola', 'AppData\Local\Hola', 'AppData\Roaming\Outbyte', 'AppData\Local\Outbyte', 'Downloads\TS Recommended Apps')

# ---------------------------------------------------------------- log
function Write-PupLog {
  param([string]$Text, [string]$Color = 'Gray')
  Write-Host $Text -ForegroundColor $Color
  if ($Script:PupLog) { Add-Content -LiteralPath $Script:PupLog -Value $Text -Encoding UTF8 }
}
function Write-PupHeader([string]$Text) { Write-PupLog ''; Write-PupLog "===== $Text =====" 'Cyan' }
function Write-PupOk([string]$Text) { Write-PupLog "OK      $Text" 'Green' }
function Add-PupResidue([string]$Text) { $Script:PupResidue.Add($Text); Write-PupLog "RESIDUE $Text" 'Red' }
function Add-PupWarn([string]$Text) { $Script:PupWarn.Add($Text); Write-PupLog "WARN    $Text" 'Yellow' }
# RESIDUE 1 บรรทัด -> phase ที่ลบมัน ; ลำดับกฎสำคัญ: installer ใน Downloads ที่ชื่อมี 360/WPS เป็นงานของ Bundle/WPS ไม่ใช่ Clean360
function Get-PupResiduePhase([string]$Text) {
  if ($Text -match '^(UAC |บัญชี Guest|360 ยังลงทะเบียน|ไม่มี AV)') { return 'Hardening' }
  if ($Text -match '(?i)chromium|^BITS ') { return 'Dropper' }
  if ($Text -match '(?i)kingsoft|\\WPS Cloud|\\ProgramData\\WPS|\\wps_[^\\]*\.exe$|WPS Office|^CLSID |^ProgID |^นามสกุล |^(task|shortcut) : .*\\wps') { return 'WPS' }
  if ($Text -match '(?i)\\Downloads\\|opera|hola|luminati|outbyte') { return 'Bundle' }
  if ($Text -match '(?i)360|\bQH|BAPI|DsArk|minifilter|inject') { return 'Clean360' }
  return 'Other'
}

function Initialize-PupCase {
  param([string]$OutDir, [string]$Tag, [switch]$SkipAdminCheck, [switch]$Apply)
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if (-not $isAdmin -and -not $SkipAdminCheck) { Write-Host 'ต้องรันใน PowerShell แบบ Run as Administrator' -ForegroundColor Red; exit 1 }
  if ($Apply -and -not $isAdmin) { Write-Host '-Apply ต้องรันแบบ Administrator เสมอ' -ForegroundColor Red; exit 1 }
  # PowerShell (x86) มองเห็น System32 เป็น SysWOW64 และ registry คนละมุม -> ผลผิดทั้งชุด
  if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Write-Host 'นี่คือ PowerShell (x86) — ปิดแล้วเปิด "Windows PowerShell" ตัวปกติ (64-bit)' -ForegroundColor Red; exit 1 }
  $Script:PupApply = [bool]$Apply
  $Script:PupTag = $Tag
  $Script:PupCaseDir = Join-Path $OutDir $env:COMPUTERNAME
  New-Item -ItemType Directory -Path $Script:PupCaseDir -Force | Out-Null
  $Script:PupBase = Join-Path $Script:PupCaseDir ('{0}_{1}' -f $Tag, (Get-Date -Format 'yyyyMMdd_HHmmss'))
  $Script:PupLog = "$($Script:PupBase).log"
  try { Start-Transcript -Path "$($Script:PupBase).transcript.txt" -Force | Out-Null } catch {}
  $os = Get-CimInstance Win32_OperatingSystem
  $cs = Get-CimInstance Win32_ComputerSystem
  Write-PupLog ('##### CSOC PUP {0} | script {1} | {2} #####' -f $Tag, $Script:PupVersion, (Get-Date -Format s)) 'Yellow'
  Write-PupLog ('host={0} whoami={1} admin={2} apply={3}' -f $env:COMPUTERNAME, [Security.Principal.WindowsIdentity]::GetCurrent().Name, $isAdmin, $Script:PupApply)
  Write-PupLog ('OS={0} build={1} LastBoot={2} BootupState={3} PS={4}' -f $os.Caption, $os.BuildNumber, $os.LastBootUpTime, $cs.BootupState, $PSVersionTable.PSVersion)
  # hash ของ script ที่รันจริง — ตรวจ log ย้อนหลังได้ว่าใช้ version ไหน
  Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' | ForEach-Object { Write-PupLog ('script {0} sha256={1}' -f $_.Name, (Get-FileHash -LiteralPath $_.FullName).Hash) 'DarkGray' }
  if (-not $isAdmin) { Write-PupLog 'WARN    ไม่ใช่ Administrator (smoke test) — ผลบางส่วนไม่ครบ' 'Yellow' }
}

function Complete-PupCase([string]$Summary) {
  Write-PupLog ''
  Write-PupLog "log        : $($Script:PupLog)" 'Green'
  Write-PupLog "transcript : $($Script:PupBase).transcript.txt" 'Green'
  Write-PupLog "case dir   : $($Script:PupCaseDir)  (copy ทั้งโฟลเดอร์กลับมาให้ SOC)" 'Green'
  $line = '{0} | {1} | {2} | {3}' -f (Get-Date -Format s), $Script:PupTag, $Summary, (Split-Path $Script:PupLog -Leaf)
  Add-Content -LiteralPath (Join-Path $Script:PupCaseDir 'case-timeline.log') -Value $line -Encoding UTF8
  try { Stop-Transcript | Out-Null } catch {}
}

# ---------------------------------------------------------------- context
function Test-PupUserContext {
  $console = (Get-CimInstance Win32_ComputerSystem).UserName
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  Write-PupLog ('console user = {0} | PowerShell นี้ = {1} | profile = {2}' -f $console, $me, $env:USERPROFILE)
  if ($console -and $console -ne $me) {
    Add-PupWarn ("PowerShell นี้ไม่ใช่ user ที่ login หน้าจอ — ส่วน per-user (HKCU/AppData/Downloads) จะทำกับ profile ของ $me ไม่ใช่ $console")
    return $false }
  return $true
}
function Get-PupProfiles {
  Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special -and $_.LocalPath -and (Test-Path -LiteralPath $_.LocalPath) } |
    ForEach-Object { [PSCustomObject]@{ Name = (Split-Path $_.LocalPath -Leaf); Path = $_.LocalPath; Sid = $_.SID; IsMe = ($_.LocalPath -eq $env:USERPROFILE) } }
}
function Get-PupProfileHits {
  foreach ($p in Get-PupProfiles) {
    foreach ($rel in $Script:PupProfilePaths) {
      $full = Join-Path $p.Path $rel
      if (Test-Path -LiteralPath $full) { [PSCustomObject]@{ Profile = $p.Name; IsMe = $p.IsMe; Path = $full } } }
    Get-ChildItem -LiteralPath (Join-Path $p.Path 'Downloads') -File -Force -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -match $Script:PupInstallerPattern } |
      ForEach-Object { [PSCustomObject]@{ Profile = $p.Name; IsMe = $p.IsMe; Path = $_.FullName } }
  }
}
function Get-PupOfficeSuite {
  $roots = "$env:ProgramFiles\Microsoft Office", "${env:ProgramFiles(x86)}\Microsoft Office"
  $exe = @(foreach ($r in $roots) { Get-ChildItem -Path "$r\*\WINWORD.EXE", "$r\root\*\WINWORD.EXE" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName } })
  $ent = @(Get-PupUninstall '(?i)^(Microsoft Office|Microsoft 365|LibreOffice|ONLYOFFICE)' | ForEach-Object { $_.DisplayName } | Sort-Object -Unique)
  [PSCustomObject]@{ Found = [bool]($exe.Count -or $ent.Count); Detail = ((@($exe) + @($ent)) -join ' | ') }
}
function Get-PupEncryption {
  try {
    $v = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter "DriveLetter='C:'" -ErrorAction Stop
    return @('Off', 'On', 'Unknown')[[int]$v.ProtectionStatus]
  } catch { return 'unknown (ดู Settings > Privacy & security > Device encryption)' }
}

# ---------------------------------------------------------------- 360 / services / files
function Resolve-PupExePath([string]$Cmd) {
  if (-not $Cmd) { return $null }
  $c = [Environment]::ExpandEnvironmentVariables($Cmd.Trim())
  if ($c -match '(?i)^"?([^"]*\\)?rundll32(\.exe)?"?\s+"?([^",]+)') { $c = $Matches[3].Trim() }
  elseif ($c.StartsWith('"')) { $i = $c.IndexOf('"', 1); if ($i -gt 1) { $c = $c.Substring(1, $i - 1) } else { $c = $c.Trim('"') } }
  elseif ($c -match '(?i)^(.+?\.(exe|sys|dll|cmd|bat|ps1|vbs|js|lnk))(\s|,|$)') { $c = $Matches[1] }
  $c = $c -replace '^\\\?\?\\', '' -replace '(?i)^\\SystemRoot\\', "$env:windir\"
  if ($c -match '(?i)^system32\\') { $c = Join-Path $env:windir $c }
  if ($c -and -not [IO.Path]::IsPathRooted($c)) {
    $gc = Get-Command -Name $c -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($gc) { $c = $gc.Source } }
  if ($c -match '(?i)\.lnk$' -and (Test-Path -LiteralPath $c)) { $c = (New-Object -ComObject WScript.Shell).CreateShortcut($c).TargetPath }
  return $c
}
function Split-PupCommand([string]$Cmd) {
  $c = $Cmd.Trim()
  if ($c.StartsWith('"')) { $i = $c.IndexOf('"', 1); return @($c.Substring(1, $i - 1), $c.Substring($i + 1).Trim()) }
  if ($c -match '(?i)^(.+?\.exe)\s*(.*)$') { return @($Matches[1], $Matches[2]) }
  return @($c, '')
}
function Get-PupSigner([string]$Path) {
  if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return [PSCustomObject]@{ Status = 'Missing'; Signer = '' } }
  $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction SilentlyContinue
  $cn = ''
  if ($s.SignerCertificate) { $cn = $s.SignerCertificate.Subject -replace '^.*?CN=("?)([^,"]+)\1.*$', '$2' }
  [PSCustomObject]@{ Status = [string]$s.Status; Signer = $cn }
}
function Get-PupUninstall([string]$Pattern) {
  $roots = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
  Get-ItemProperty -Path $roots -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match $Pattern } |
    Select-Object DisplayName, DisplayVersion, Publisher, UninstallString, QuietUninstallString, InstallLocation, PSPath
}
# ค่า default '(?!)' = ไม่ match อะไรเลย ('$^' ใช้ไม่ได้: match string ว่าง -> service ที่ไม่มี ImagePath ติดหมด)
function Get-PupServiceKeys([string]$Pattern = '^(360|QH|BAPI|DsArk)', [string]$ImageRegex = '(?!)') {
  Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | ForEach-Object {
    $p = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
    $img = [string]$p.ImagePath
    if ($_.PSChildName -match $Pattern -or $img -match $ImageRegex) {
      $exe = Resolve-PupExePath $img
      [PSCustomObject]@{ Name = $_.PSChildName; Start = $p.Start; Type = $p.Type; ImagePath = $img; ImageExists = [bool]($exe -and (Test-Path -LiteralPath $exe)) } } }
}
function Get-PupDriverFiles([string[]]$Include = @('360*.sys', 'BAPI*.sys', 'DsArk*.sys')) {
  # path ต้องลงท้าย \* — ไม่งั้น -Include บน PS 5.1 ไม่คืนอะไรเลย (bug ของ v2: ไม่เคยเห็น .sys)
  Get-ChildItem -Path "$env:windir\System32\drivers\*" -Include $Include -Force -ErrorAction SilentlyContinue
}
function Get-Pup360State {
  $proc = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(QH|360)' -or $_.Path -match '\\360\\' })
  $mf = @(fltmc.exe filters 2>$null | Select-String '360' | ForEach-Object { $_.Line.Trim() })
  $inj = 0
  foreach ($p in Get-Process -ErrorAction SilentlyContinue) { try { if ($p.Modules | Where-Object { $_.FileName -match '\\360\\' }) { $inj++ } } catch {} }
  $keys = @(Get-PupServiceKeys)
  $uninst = @(Get-PupUninstall '(?i)360 Total Security|360 Safe|Qihoo')
  $guard = @($proc | Where-Object { $_.Name -match '^(QHActiveDefense|QHWatchdog|QHSafeTray|360Tray)$' })
  $state = 'ABSENT'
  if ($guard.Count) { $state = 'ACTIVE' }
  elseif ($mf.Count -or $inj -or $keys.Count -or $proc.Count -or $uninst.Count -or (Test-Path -LiteralPath "${env:ProgramFiles(x86)}\360")) { $state = 'ZOMBIE' }
  [PSCustomObject]@{ State = $state; Processes = $proc; Guard = $guard; Minifilters = $mf; InjectedProcs = $inj; Keys = $keys; Uninstall = $uninst }
}

# ---------------------------------------------------------------- autostart / tasks / BITS
function Get-PupRunValues {
  foreach ($k in $Script:PupRunKeys) {
    $props = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    foreach ($pr in $props.PSObject.Properties) {
      # ค่า (default) ที่ว่างของ key Run ไม่ใช่ autostart (เคยขึ้น WARN Missing ปลอม)
      if ($pr.Name -in $Script:PupPsMeta -or ($pr.Name -eq '(default)' -and -not [string]$pr.Value)) { continue }
      [PSCustomObject]@{ Key = $k; Name = $pr.Name; Value = [string]$pr.Value } } }
}
function Get-PupTaskCache {
  if ($null -eq $Script:PupTaskCache) { $Script:PupTaskCache = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' }) }
  $Script:PupTaskCache
}
function Get-PupTasks([string]$NameRegex, [string]$ExecRegex = '(?!)') {
  Get-PupTaskCache | Where-Object { $_.TaskName -match $NameRegex -or $_.TaskPath -match $NameRegex -or (@($_.Actions | ForEach-Object { [string]$_.Execute }) -match $ExecRegex) }
}
function New-PupAutostart([string]$Kind, [string]$Where, [string]$Cmd) {
  $exe = Resolve-PupExePath $Cmd
  $sig = Get-PupSigner $exe
  [PSCustomObject]@{ Kind = $Kind; Where = $Where; Command = $Cmd; Exe = $exe; Status = $sig.Status; Signer = $sig.Signer }
}
function Get-PupAutostart {
  foreach ($r in Get-PupRunValues) { New-PupAutostart 'Run' "$($r.Key)\$($r.Name)" $r.Value }
  $sh = New-Object -ComObject WScript.Shell
  foreach ($d in "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup") {
    Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
      $t = $_.FullName
      if ($_.Extension -eq '.lnk') { $t = $sh.CreateShortcut($_.FullName).TargetPath }
      New-PupAutostart 'Startup' $_.FullName $t } }
  foreach ($task in Get-PupTaskCache) {
    foreach ($a in @($task.Actions)) {
      if ($a.Execute) { New-PupAutostart 'Task' ($task.TaskPath + $task.TaskName) ('"{0}" {1}' -f ([string]$a.Execute).Trim('"'), $a.Arguments) } } }
}
function Get-PupBitsJobs {
  $jobs = @()
  try { $jobs = @(Get-BitsTransfer -AllUsers -ErrorAction Stop) } catch { return }
  foreach ($j in $jobs) {
    $urls = @($j.FileList | ForEach-Object { $_.RemoteName }) -join ' '
    $txt = "$($j.DisplayName) $urls"
    $cls = 'unknown'
    if ($txt -match '(?i)chromium|qihoo|360totalsecurity|\b360\b|wps|kingsoft|opera|hola|outbyte') { $cls = 'pup' }
    elseif ($txt -match '(?i)gvt1\.com|google|microsoft|windowsupdate|msedge|office|live\.com') { $cls = 'known' }
    [PSCustomObject]@{ Job = $j; Name = $j.DisplayName; Owner = $j.OwnerAccount; State = $j.JobState; Urls = $urls; Class = $cls } }
}

# ---------------------------------------------------------------- WPS registry (profile ที่รันอยู่)
function Get-PupWpsRegistry {
  $clsid = @(Get-ChildItem 'HKCU:\Software\Classes\CLSID' -ErrorAction SilentlyContinue | ForEach-Object {
    $key = $_
    $name = [string](Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction SilentlyContinue).'(default)'
    $srv = @(foreach ($sub in 'LocalServer32', 'LocalServer', 'InprocServer32') {
      [string](Get-ItemProperty -LiteralPath (Join-Path $key.PSPath $sub) -ErrorAction SilentlyContinue).'(default)' }) -join ' ; '
    if ($srv -match $Script:PupKingsoftPath -or $name -match '(?i)^(wps|kingsoft)') { [PSCustomObject]@{ Id = $key.PSChildName; PSPath = $key.PSPath; Name = $name; Server = $srv } } })
  $classes = @(Get-ChildItem 'HKCU:\Software\Classes' -ErrorAction SilentlyContinue)
  $progid = @($classes | Where-Object { $_.PSChildName -match '^(KWPS|KET|KWPP|WPS)\.' })
  $ext = @($classes | Where-Object { $_.PSChildName -like '.*' } | ForEach-Object {
    $v = [string](Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).'(default)'
    if ($v -match '^(KWPS|KET|KWPP|WPS)\.') { [PSCustomObject]@{ Ext = $_.PSChildName; Value = $v } } })
  [PSCustomObject]@{ KingsoftKey = (Test-Path 'HKCU:\Software\Kingsoft'); Clsid = $clsid; ProgId = $progid; ExtDefault = $ext }
}
# นับไฟล์ที่อาจเป็นเอกสาร user (ไม่นับ cache ของ WPS) — มีไฟล์ = ห้ามลบอัตโนมัติ
function Get-PupUserDocCount([string]$Dir) {
  if (-not (Test-Path -LiteralPath $Dir)) { return -1 }
  @(Get-ChildItem -LiteralPath $Dir -Recurse -Force -File -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -notmatch '(?i)\\hyperionlocalcache\\' -and $_.Name -ne 'desktop.ini' }).Count
}

# ---------------------------------------------------------------- AV / Defender
function Get-PupAvState {
  $wsc = @()
  try {
    $wsc = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object {
      # productState byte กลาง: bit 0x10 = เปิดใช้งาน
      [PSCustomObject]@{ Name = $_.displayName; Enabled = ((([int64]$_.productState -shr 8) -band 0x10) -ne 0) } })
  } catch {}
  $mp = $null
  try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch {}
  [PSCustomObject]@{ Wsc = $wsc; Mp = $mp }
}

$Script:Count = @{ would = 0; done = 0; fail = 0; block = 0 }

# ---------------------------------------------------------------- action helpers
# $Do ถูกเรียกใน scope ของผู้เรียก (dynamic scope) — ห้ามใช้ชื่อตัวแปร $What/$Do และ $_ ข้างใน
function Invoke-PupAction([string]$What, [scriptblock]$Do) {
  if (-not $Script:PupApply) { $Script:Count.would++; Write-PupLog "DRY-RUN จะทำ: $What" 'DarkCyan'; return }
  try { & $Do | Out-Null; $Script:Count.done++; Write-PupLog "DONE    $What" 'Green' }
  catch { $Script:Count.fail++; Write-PupLog ("FAILED  $What | " + ($_.Exception.Message -replace '\s+', ' ').Trim()) 'Red' }
}
function Write-PupBlock([string]$Text) {
  $Script:Count.block++
  Write-PupLog "BLOCK   $Text" 'Red'
  if (-not $Script:PupApply) { Write-PupLog '        (dry-run: ถ้าใส่ -Apply จะหยุดตรงนี้)' 'DarkGray' }
}
function ConvertTo-RegExePath([string]$Path) {
  $Path -replace '^Microsoft\.PowerShell\.Core\\Registry::', '' -replace '^Registry::', '' -replace '^(HKLM|HKCU):', '$1'
}
function Backup-PupReg([string]$RegPath) {
  if (-not $Script:PupApply) { return }
  $dir = Join-Path $Script:PupCaseDir 'backup-reg'
  New-Item -ItemType Directory -Path $dir -Force | Out-Null
  $file = Join-Path $dir ((($RegPath -replace '[\\/:*?"<>|{} ]', '_') + '_' + (Get-Date -Format 'HHmmssfff')) + '.reg')
  $out = (reg.exe export $RegPath $file /y 2>&1) -join ' '
  if ($LASTEXITCODE -eq 0) { Write-PupLog "BACKUP  $RegPath -> backup-reg\$(Split-Path $file -Leaf)" 'DarkGray' }
  else { Write-PupLog "WARN    backup registry ไม่ได้ $RegPath | $out" 'Yellow' }
}
function Remove-PupPath([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return }
  Invoke-PupAction "ลบ $Path" {
    Remove-Item -LiteralPath $Path -Recurse -Force -Confirm:$false -ErrorAction SilentlyContinue -ErrorVariable rmErr
    if (Test-Path -LiteralPath $Path) { throw ('ยังลบไม่หมด (ไฟล์ถูกล็อก -> ลองอีกครั้งใน PostReboot): ' + ((@($rmErr) | Select-Object -First 2 | ForEach-Object { $_.Exception.Message }) -join ' ; ')) }
  }
}
function Remove-PupRegKey([string]$PsPath) {
  if (-not (Test-Path -LiteralPath $PsPath)) { return }
  $regPath = ConvertTo-RegExePath $PsPath
  Backup-PupReg $regPath
  Invoke-PupAction "ลบ registry key $regPath" { Remove-Item -LiteralPath $PsPath -Recurse -Force -ErrorAction Stop }
}
function Remove-PupRegValue([string]$KeyPath, [string]$Name) {
  Backup-PupReg (ConvertTo-RegExePath $KeyPath)
  Invoke-PupAction "ลบ registry value $KeyPath -> $Name" { Remove-ItemProperty -LiteralPath $KeyPath -Name $Name -Force -ErrorAction Stop }
}
function Remove-PupService([string]$Name) {
  $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
  if (-not (Test-Path -LiteralPath $key)) { return }
  $p = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
  Write-PupLog ('        service {0} Start={1} Type={2} ImagePath={3}' -f $Name, $p.Start, $p.Type, $p.ImagePath)
  Backup-PupReg "HKLM\SYSTEM\CurrentControlSet\Services\$Name"
  $isProcess = [int]$p.Type -ge 16
  Invoke-PupAction "sc.exe delete $Name" {
    # หยุดเฉพาะ service ที่เป็น process — ไม่สั่ง stop kernel driver ที่โหลดอยู่ (ปล่อยให้ reboot ถอดเอง)
    if ($isProcess) { Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue }
    $out = (sc.exe delete $Name 2>&1) -join ' '
    $rc = $LASTEXITCODE
    Write-PupLog "        sc delete $Name -> exit $rc $out" 'DarkGray'
    # 1072 = marked for deletion (หายตอน reboot) ; 5 = Access denied (QHProtected ปกติ reboot เคลียร์)
    if ($rc -eq 5) { Write-PupLog "        $Name Access denied = คาดไว้ (QHProtected) -> Restart แล้ว PostReboot ลองอีกครั้ง" 'Yellow' }
    elseif ($rc -notin 0, 1072) { throw "sc delete exit $rc" }
  }
}
function Remove-PupTask($Task) {
  $full = $Task.TaskPath + $Task.TaskName
  # รายการ task มาจาก cache — ตัวถอนของโปรแกรมอาจลบ task ไปแล้ว ไม่นับเป็น FAILED
  if (-not (Get-ScheduledTask -TaskName $Task.TaskName -TaskPath $Task.TaskPath -ErrorAction SilentlyContinue)) { Write-PupLog "        task $full หายไปแล้ว -> ข้าม" 'DarkGray'; return }
  if ($Script:PupApply) {
    $dir = Join-Path $Script:PupCaseDir 'backup-task'
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    try { Export-ScheduledTask -TaskName $Task.TaskName -TaskPath $Task.TaskPath -ErrorAction Stop | Out-File -LiteralPath (Join-Path $dir (($full -replace '[\\/:*?"<>| ]', '_') + '.xml')) -Encoding UTF8 } catch {}
  }
  Invoke-PupAction "ลบ scheduled task $full" { Unregister-ScheduledTask -TaskName $Task.TaskName -TaskPath $Task.TaskPath -Confirm:$false -ErrorAction Stop }
}
function Save-PupSample([string]$Path) {
  if (-not $Script:PupApply -or -not (Test-Path -LiteralPath $Path)) { return }
  $dir = Join-Path $Script:PupCaseDir 'samples'
  New-Item -ItemType Directory -Path $dir -Force | Out-Null
  Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object { Write-PupLog ('SAMPLE  sha256={0} {1}' -f (Get-FileHash -LiteralPath $_.FullName).Hash, $_.FullName) 'DarkGray' }
  $zip = Join-Path $dir ((Split-Path $Path -Leaf) + '.zip')
  try { Compress-Archive -LiteralPath $Path -DestinationPath $zip -Force -ErrorAction Stop; Write-PupLog "SAMPLE  -> samples\$(Split-Path $zip -Leaf)" 'DarkGray' }
  catch { Write-PupLog "WARN    zip sample ไม่ได้ $Path | $($_.Exception.Message)" 'Yellow' }
}
function Stop-PupProcess([string]$PathRegex) {
  foreach ($proc in @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -match $PathRegex })) {
    Invoke-PupAction ('หยุด process {0} pid={1} {2}' -f $proc.Name, $proc.Id, $proc.Path) { Stop-Process -Id $proc.Id -Force -ErrorAction Stop } }
}
function Remove-PupRunMatch([string]$NameRegex, [string]$ValueRegex) {
  foreach ($r in @(Get-PupRunValues | Where-Object { $_.Name -match $NameRegex -or $_.Value -match $ValueRegex })) {
    Write-PupLog ('        Run {0} -> {1} = {2}' -f $r.Key, $r.Name, $r.Value)
    Remove-PupRegValue $r.Key $r.Name }
}
function Remove-PupShortcut([string]$NameRegex) {
  $roots = "$env:PUBLIC\Desktop", "$env:USERPROFILE\Desktop", "$env:APPDATA\Microsoft\Windows\Start Menu\Programs", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs"
  foreach ($d in $roots) { foreach ($f in @(Get-ChildItem -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $NameRegex })) { Remove-PupPath $f.FullName } }
}
function Start-PupUninstaller($Entry) {
  $cmd = [string]$Entry.UninstallString
  Write-PupLog ('        uninstall: {0} {1} | {2}' -f $Entry.DisplayName, $Entry.DisplayVersion, $cmd)
  if (-not $cmd) { Write-PupLog '        ไม่มี UninstallString -> ข้าม' 'Yellow'; return }
  $parts = Split-PupCommand $cmd
  if ($parts[0] -notmatch '(?i)msiexec' -and -not (Test-Path -LiteralPath $parts[0])) { Write-PupLog "        ไม่พบไฟล์ตัวถอน $($parts[0]) -> ข้าม (ถอนไปแล้ว?)" 'Yellow'; return }
  Invoke-PupAction "เปิดตัวถอน $($Entry.DisplayName) (GUI)" {
    if ($parts[1]) { Start-Process -FilePath $parts[0] -ArgumentList $parts[1] -ErrorAction Stop } else { Start-Process -FilePath $parts[0] -ErrorAction Stop }
    Write-Host ''
    Write-Host '>>> กดผ่านหน้าต่างตัวถอนให้จบ: เลือกถอนจริง / ปฏิเสธ repair-keep-feedback / หน้าเว็บที่เด้ง (vendor=360) ปิดแท็บ ห้ามกดปุ่มในหน้านั้น' -ForegroundColor Yellow
    $null = Read-Host '>>> ตัวถอนปิดแล้ว กด Enter เพื่อไปต่อ'
    $Script:PupTaskCache = $null
  }
}
function Restart-PupExplorer {
  Invoke-PupAction 'restart explorer.exe (ปล่อย shell extension ของ WPS ที่ล็อกไฟล์)' {
    Stop-Process -Name explorer -Force -ErrorAction Stop
    Start-Sleep -Seconds 4
    if (-not (Get-Process -Name explorer -ErrorAction SilentlyContinue)) { Start-Process explorer.exe }
  }
}
