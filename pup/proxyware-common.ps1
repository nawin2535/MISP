<#
=====================================================================
 proxyware-common.ps1 - ฟังก์ชันร่วมของ proxyware-dfir.ps1 / proxyware-remove.ps1 (CSOC-SSJ)
 ห้ามรันตรง ; ต้องมี pup-common.ps1 ในโฟลเดอร์เดียวกัน (log / dry-run / backup / ลบ ใช้ชุดเดียวกับหน้า 17)
 proxyware = โปรแกรมที่ให้คนนอกใช้เครื่องเราเป็นทางออก internet (residential proxy)
 เคสอ้างอิง ต.ค. 69: Infatica P2B (agent 111) , Bright Data SDK ที่มากับ FormatFactory (agent 036/063)
=====================================================================
#>
. (Join-Path $PSScriptRoot 'pup-common.ps1')
$Script:PupVersion = 'proxyware v1.1 2569-11-27'

# Regex = ชื่อ/path ของตัว proxyware ; Host = ชื่อใน Uninstall ของโปรแกรมที่พามา ; HostDir = folder ของ host ใต้ Program Files
# host ถูกถอนทั้งตัว (เว้น -KeepHostApp) เพราะ updater ของ host (net_updater64.exe) ปลุก SDK กลับมาเองได้
$Script:PxFamilies = @(
  [PSCustomObject]@{ Name = 'Infatica'; Regex = 'infatica'; Host = '(?!)'; HostDir = @() }
  [PSCustomObject]@{ Name = 'BrightData'; Regex = 'brightdata|bright ?sdk|luminati|lum_sdk|brd_sdk|[\\/]net_updater(32|64)?\.exe'; Host = '^Format ?Factory'; HostDir = @('FormatFactory') }
)
$Script:PxAllRegex = ($Script:PxFamilies | ForEach-Object { $_.Regex }) -join '|'
# IoC จาก FW Daily 21 ต.ค. 69 (policy 35): 3 ตัวแรก = ปลายทาง :8886 ของ Infatica ; ตัวท้าย = ip-api.com
# (ip-api.com โปรแกรมทั่วไปก็เรียกได้ -> ดู process ที่ผูกใน ATTRIBUTION ก่อนสรุป)
$Script:PxWatchIp = '185.162.130.27', '185.162.130.28', '185.223.94.98', '208.95.112.1'
$Script:PxSharedIp = '208.95.112.1'   # บริการกลางที่โปรแกรมทั่วไปใช้ด้วย: Verify ผูกกับ process อื่น = WARN ไม่ใช่ RESIDUE
$Script:PxScanRoot = $null   # smoke test: สแกน folder นี้แทน Program Files / ProgramData / AppData
# รันจาก task ฟลีต (SYSTEM ไม่มีคนกด): ตัวถอนต้องรู้แบบเงียบ ไม่รู้ = ไม่เปิด (GUI ใน session 0 ค้างจน timeout) -> WARN ให้ทำทาง VNC
$Script:PxUnattended = $false
$Script:PxUninstallTimeoutSec = 300

function Get-PxFamily([string]$Text) {
  if (-not $Text) { return $null }
  foreach ($f in $Script:PxFamilies) { if ($Text -match $f.Regex) { return $f.Name } }
  return $null
}
function New-PxItem($Family, [string]$Kind, [string]$Where, [string]$Detail, $Ref = $null) {
  [PSCustomObject]@{ Family = $Family; Kind = $Kind; Where = $Where; Detail = $Detail; Ref = $Ref }
}
function Get-PxScanRoots {
  if ($Script:PxScanRoot) { return @($Script:PxScanRoot) }
  $r = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData)
  foreach ($p in Get-PupProfiles) {
    foreach ($rel in 'AppData\Local', 'AppData\Local\Programs', 'AppData\Roaming', 'AppData\LocalLow') { $r += (Join-Path $p.Path $rel) } }
  @($r | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)
}
function Get-PxHostDirs($Family) {
  $roots = if ($Script:PxScanRoot) { @($Script:PxScanRoot) } else { @($env:ProgramFiles, ${env:ProgramFiles(x86)}) }
  foreach ($r in @($roots | Where-Object { $_ } | Sort-Object -Unique)) {
    foreach ($d in $Family.HostDir) { $p = Join-Path $r $d; if (Test-Path -LiteralPath $p) { $p } } }
}

# ---------------------------------------------------------------- state
# ทุกแหล่งที่ proxyware ฝังตัวได้ ; item ทุกตัวมี Ref = object จริงสำหรับขั้นลบ
function Get-PxState {
  $items = New-Object System.Collections.Generic.List[object]
  $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
  $byPid = @{}
  foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }
  foreach ($p in $procs) {
    if ($p.ProcessId -eq $PID) { continue }
    $f = Get-PxFamily ('{0} {1} {2}' -f $p.Name, $p.ExecutablePath, $p.CommandLine)
    if (-not $f) { continue }
    $par = $byPid[[int]$p.ParentProcessId]
    $items.Add((New-PxItem $f 'process' ([string]$p.ExecutablePath) ('pid={0} parent={1}({2}) {3} | cmd={4}' -f $p.ProcessId, $par.Name, $p.ParentProcessId, $par.ExecutablePath, $p.CommandLine) $p)) }

  foreach ($k in @(Get-PupServiceKeys $Script:PxAllRegex $Script:PxAllRegex)) {
    $items.Add((New-PxItem (Get-PxFamily "$($k.Name) $($k.ImagePath)") 'service' $k.Name ('Start={0} image={1}' -f $k.Start, $k.ImagePath) $k)) }

  # รวม task ใต้ \Microsoft\ ด้วย (ตัวที่อยากซ่อนชอบไปอยู่ตรงนั้น) และดู Arguments ไม่ใช่แค่ Execute
  foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
    $act = @($t.Actions | ForEach-Object { '{0} {1}' -f $_.Execute, $_.Arguments }) -join ' ; '
    $f = Get-PxFamily ('{0}{1} {2}' -f $t.TaskPath, $t.TaskName, $act)
    if ($f) { $items.Add((New-PxItem $f 'task' ($t.TaskPath + $t.TaskName) "state=$($t.State) action=$act" $t)) } }

  foreach ($r in @(Get-PupRunValues)) {
    $f = Get-PxFamily "$($r.Name) $($r.Value)"
    if ($f) { $items.Add((New-PxItem $f 'run' "$($r.Key)\$($r.Name)" $r.Value $r)) } }

  foreach ($e in @(Get-PupUninstall $Script:PxAllRegex)) {
    $items.Add((New-PxItem (Get-PxFamily $e.DisplayName) 'uninstall' $e.DisplayName ('{0} | {1}' -f $e.DisplayVersion, $e.UninstallString) $e)) }

  foreach ($root in Get-PxScanRoots) {
    foreach ($d in @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue)) {
      $f = Get-PxFamily $d.Name
      if ($f) { $items.Add((New-PxItem $f 'folder' $d.FullName ('created={0:s}' -f $d.CreationTime) $d)) } } }

  # host app: เป็นงานเฉพาะเมื่อพบ SDK (ไฟล์ใน folder host หรือหลักฐานอื่นของ family) ; ไม่พบ = แค่เตือน
  $hostOnly = New-Object System.Collections.Generic.List[object]
  foreach ($fam in $Script:PxFamilies) {
    $hasSdk = @($items | Where-Object { $_.Family -eq $fam.Name }).Count -gt 0
    foreach ($hd in @(Get-PxHostDirs $fam)) {
      foreach ($sf in @(Get-ChildItem -LiteralPath $hd -File -Recurse -Depth 1 -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match $fam.Regex })) {
        $hasSdk = $true
        $items.Add((New-PxItem $fam.Name 'hostfile' $sf.FullName ('{0:N0} bytes modified={1:s}' -f $sf.Length, $sf.LastWriteTime) $sf)) } }
    foreach ($e in @(Get-PupUninstall $fam.Host)) {
      if ($hasSdk) { $items.Add((New-PxItem $fam.Name 'host' $e.DisplayName ('{0} | {1}' -f $e.DisplayVersion, $e.UninstallString) $e)) }
      else { $hostOnly.Add($e) } } }

  try {
    foreach ($af in @(Get-NetFirewallApplicationFilter -ErrorAction Stop | Where-Object { $_.Program -match $Script:PxAllRegex })) {
      foreach ($ru in @($af | Get-NetFirewallRule -ErrorAction SilentlyContinue)) {
        $items.Add((New-PxItem (Get-PxFamily $af.Program) 'firewall' $ru.Name ('{0} dir={1} action={2} program={3}' -f $ru.DisplayName, $ru.Direction, $ru.Action, $af.Program) $ru)) } }
  } catch { Write-PupLog "WARN    อ่าน firewall rule ไม่ได้: $($_.Exception.Message)" 'Yellow' }

  $pids = @($items | Where-Object { $_.Kind -eq 'process' } | ForEach-Object { [int]$_.Ref.ProcessId })
  # คืนเป็น array: PS 5.1 ใช้ @() ครอบ List[object] ไม่ได้ (Argument types do not match)
  [PSCustomObject]@{ Items = $items.ToArray(); HostOnly = $hostOnly.ToArray(); Pids = $pids }
}

# ---------------------------------------------------------------- network
# FW ทิ้ง SYN จึงไม่มี ESTABLISHED (DFIR เดิมดูแค่ ESTABLISHED) แต่ socket ค้าง SynSent ~21 วิ ต่อครั้ง (Windows retry)
# -> ดูตาราง TCP เป็นรอบ แล้วนับรวมใน memory: 1 แถวต่อ (pid, ปลายทาง, port, state) ไม่ว่าจะยิงกี่ครั้ง
# Get-NetTCPConnection ใช้ ~3 วิ/รอบ (วัด 23 ต.ค. 69) + พัก $Interval -> รอบจริง ~5 วิ ยังทันช่วง SynSent
# Polls = จำนวนรอบที่เห็น socket (ไม่ใช่จำนวนครั้งที่ยิง) ; เกิน MaxRows แถวใหม่ถูกทิ้ง = ไฟล์ไม่โต
function Watch-PxNetwork {
  param([int]$Seconds, [string[]]$WatchIp, [int[]]$ProxyPid = @(), [int]$Interval = 2, [int]$MaxRows = 500)
  $agg = @{}
  $pinfo = @{}
  $Script:PxNetDropped = 0
  $Script:PxNetPolls = 0
  $end = (Get-Date).AddSeconds($Seconds)
  while ($true) {
    $Script:PxNetPolls++
    $now = Get-Date
    foreach ($c in @(Get-NetTCPConnection -ErrorAction SilentlyContinue)) {
      $state = [string]$c.State
      if ($state -in 'Listen', 'Bound') { continue }
      $ra = [string]$c.RemoteAddress
      $op = [int]$c.OwningProcess
      if (-not ($WatchIp -contains $ra -or $ProxyPid -contains $op)) { continue }
      $k = '{0}|{1}|{2}|{3}' -f $op, $ra, $c.RemotePort, $state
      if ($agg.ContainsKey($k)) { $agg[$k].Polls++; $agg[$k].Last = $now; continue }
      if ($agg.Count -ge $MaxRows) { $Script:PxNetDropped++; continue }
      if (-not $pinfo.ContainsKey($op)) {
        $gp = Get-Process -Id $op -ErrorAction SilentlyContinue
        $pinfo[$op] = @([string]$gp.Name, [string]$gp.Path) }
      $agg[$k] = [PSCustomObject]@{ Pid = $op; Remote = $ra; Port = [int]$c.RemotePort; State = $state; Polls = 1; First = $now; Last = $now }
    }
    if ((Get-Date) -ge $end) { break }
    Start-Sleep -Seconds $Interval
  }
  $dns = @{}
  foreach ($d in @(Get-DnsClientCache -ErrorAction SilentlyContinue)) { if ($d.Data) { $dns[[string]$d.Data] = [string]$d.Entry } }
  $hash = @{}
  foreach ($r in @($agg.Values | Sort-Object Polls -Descending)) {
    $name, $path = $pinfo[$r.Pid]
    if ($path -and -not $hash.ContainsKey($path)) { $hash[$path] = (Get-FileHash -LiteralPath $path -ErrorAction SilentlyContinue).Hash }
    [PSCustomObject]@{
      Pid = $r.Pid; Process = $name; Family = (Get-PxFamily "$name $path"); Remote = $r.Remote; Port = $r.Port; Hostname = $dns[$r.Remote]
      State = $r.State; Polls = $r.Polls; First = $r.First.ToString('s'); Last = $r.Last.ToString('s'); Path = $path; SHA256 = $(if ($path) { $hash[$path] }) }
  }
}
function Write-PxNetSummary($Rows, [string[]]$WatchIp, [switch]$Verify) {
  $Rows = @($Rows)
  Write-PupLog ('ดูไป {0} รอบ | แถว {1} | เกินเพดาน (นับต่อรอบ) {2}' -f $Script:PxNetPolls, $Rows.Count, $Script:PxNetDropped)
  $hit = @($Rows | Where-Object { $WatchIp -contains $_.Remote })
  foreach ($g in @($hit | Group-Object Pid)) {
    $r0 = $g.Group[0]
    $dst = @($g.Group | ForEach-Object { '{0}:{1} {2} x{3}' -f $_.Remote, $_.Port, $_.State, $_.Polls }) -join ' ; '
    $line = 'ATTRIBUTION {0} pid={1} {2} -> {3}' -f $r0.Process, $r0.Pid, $r0.Path, $dst
    $sharedOnly = -not @($g.Group | Where-Object { $Script:PxSharedIp -notcontains $_.Remote }).Count
    if ($Verify -and ($r0.Family -or -not $sharedOnly)) { Add-PupResidue $line }
    elseif ($r0.Family) { Write-PupLog "        $line" 'Cyan' }
    else { Add-PupWarn "$line (ไม่ใช่ proxyware ที่รู้จัก - ส่ง log ให้ SOC)" } }
  # FW ทิ้ง SYN เงียบ = socket ค้าง ~21 วิ เห็นแน่ ; ถ้า FW ตอบ RST socket หายในเสี้ยววินาที อาจไม่ทันรอบที่ดู
  if (-not $hit.Count) { Write-PupLog '        ไม่เห็น connection ไปปลายทางเฝ้าดูในช่วงนี้ (ไม่เห็น != ไม่มี: ยืนยันด้วย FW Daily วันถัดไปว่า policy 35 ของเครื่องนี้เป็น 0)' }
  foreach ($g in @($Rows | Where-Object { $_.Family } | Group-Object Pid)) {
    $n = @($g.Group | ForEach-Object { $_.Remote } | Sort-Object -Unique).Count
    $line = 'proxyware {0} pid={1} คุยกับ {2} ปลายทาง' -f $g.Group[0].Process, $g.Name, $n
    if ($n -ge 10) { Add-PupWarn "$line - น่าจะกำลังส่ง traffic ของคนอื่น (relay) ปลายทางทั้งหมดอยู่ใน _net.csv" }
    else { Write-PupLog "        $line" } }
}

# ---------------------------------------------------------------- origin / IOC
function Get-PxInstallTime($Items, [string]$Family) {
  $t = @($Items | Where-Object { $_.Family -eq $Family -and $_.Kind -in 'folder', 'hostfile' } | ForEach-Object { $_.Ref.CreationTime })
  if ($t.Count) { return ($t | Sort-Object | Select-Object -First 1) }
  return $null
}
# ของที่เกิดช่วงเดียวกับเวลาติดตั้ง = ผู้ต้องสงสัยว่าพา proxyware มา (โปรแกรมที่ลง / ไฟล์ที่โหลด / folder ใหม่)
function Find-PxOrigin([datetime]$At, [int]$Days = 2) {
  $from = $At.Date.AddDays(-$Days)
  $to = $At.Date.AddDays($Days + 1)
  $roots = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
  foreach ($e in @(Get-ItemProperty -Path $roots -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and "$($_.InstallDate)" -match '^\d{8}$' })) {
    # InstallDate บางโปรแกรมเขียนผิด (เช่น 20241399) -> TryParse กัน exception ทั้ง section
    $d = [datetime]::MinValue
    if (-not [datetime]::TryParseExact([string]$e.InstallDate, 'yyyyMMdd', $null, 'None', [ref]$d)) { continue }
    if ($d -ge $from -and $d -lt $to) { [PSCustomObject]@{ When = $d.ToString('yyyy-MM-dd'); Kind = 'installed'; What = ('{0} {1} [{2}]' -f $e.DisplayName, $e.DisplayVersion, $e.Publisher) } } }
  foreach ($p in Get-PupProfiles) {
    foreach ($sub in 'Downloads', 'Desktop') {
      Get-ChildItem -LiteralPath (Join-Path $p.Path $sub) -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -match '^\.(exe|msi|zip|rar|7z|iso)$' -and $_.CreationTime -ge $from -and $_.CreationTime -lt $to } |
        Select-Object -First 20 | ForEach-Object { [PSCustomObject]@{ When = $_.CreationTime.ToString('s'); Kind = "file[$($p.Name)]"; What = $_.FullName } } } }
  foreach ($r in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData | Where-Object { $_ } | Sort-Object -Unique)) {
    Get-ChildItem -LiteralPath $r -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.CreationTime -ge $from -and $_.CreationTime -lt $to } |
      ForEach-Object { [PSCustomObject]@{ When = $_.CreationTime.ToString('s'); Kind = 'folder'; What = $_.FullName } } }
}
function Get-PxIocRows($Items) {
  $paths = New-Object System.Collections.Generic.List[string]
  foreach ($i in $Items) {
    switch ($i.Kind) {
      'folder' { Get-ChildItem -LiteralPath $i.Where -Recurse -Depth 4 -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.exe', '.dll', '.sys' } | Select-Object -First 200 | ForEach-Object { $paths.Add($_.FullName) } }
      'hostfile' { $paths.Add($i.Where) }
      'process' { if ($i.Where) { $paths.Add($i.Where) } }
      'service' { $x = Resolve-PupExePath $i.Ref.ImagePath; if ($x) { $paths.Add($x) } } } }
  foreach ($p in @($paths | Sort-Object -Unique)) {
    if (-not (Test-Path -LiteralPath $p)) { continue }
    $fi = Get-Item -LiteralPath $p -Force
    $sig = Get-PupSigner $p
    [PSCustomObject]@{ SHA256 = (Get-FileHash -LiteralPath $p).Hash; File = $fi.Name; Family = (Get-PxFamily $p); Signer = $sig.Signer; Status = $sig.Status
      Size = $fi.Length; Created = $fi.CreationTime.ToString('s'); Modified = $fi.LastWriteTime.ToString('s'); Path = $p } }
}

# ---------------------------------------------------------------- remove
# แบบเงียบเฉพาะชนิดที่พิสูจน์ได้จากตัวไฟล์ ; NSIS ใส่ _?= ให้รันที่เดิมและรอจนจบ (ไม่งั้นมัน copy ตัวเองไป TEMP แล้ว exit ทันที)
function Get-PxSilentArgs([string]$Exe, [string]$Arg) {
  if ($Exe -match '(?i)msiexec') {
    if ($Arg -notmatch '(?i)/X\s*\{') { return $null }
    return (($Arg -replace '(?i)\s*/q\S*', '') + ' /qn /norestart').Trim() }
  if (-not (Test-Path -LiteralPath $Exe)) { return $null }
  $txt = Get-PxFileHead $Exe
  if ($txt -match 'Inno Setup') { return ("$Arg /VERYSILENT /SUPPRESSMSGBOXES /NORESTART").Trim() }
  if ($txt -match 'Nullsoft') { return ('{0} /S _?={1}' -f $Arg, [IO.Path]::GetDirectoryName($Exe)).Trim() }
  return $null
}
function Get-PxFileHead([string]$Path, [int]$Bytes = 2MB) {
  try {
    $fs = [IO.File]::OpenRead($Path)
    try { $buf = New-Object byte[] ([Math]::Min($Bytes, $fs.Length)); $n = $fs.Read($buf, 0, $buf.Length) } finally { $fs.Dispose() }
    return [Text.Encoding]::ASCII.GetString($buf, 0, $n)
  } catch { return '' }
}
function Start-PxUninstaller($Entry) {
  $cmd = [string]$Entry.UninstallString
  Write-PupLog ('        uninstall: {0} {1} | {2}' -f $Entry.DisplayName, $Entry.DisplayVersion, $cmd)
  if (-not $cmd) { Add-PupWarn "$($Entry.DisplayName) ไม่มี UninstallString - ขั้นล้างที่เหลือจะลบแทน"; return }
  $parts = Split-PupCommand $cmd
  $exe = $parts[0]
  $arg = $parts[1]
  if ($exe -notmatch 'msiexec' -and -not (Test-Path -LiteralPath $exe)) { Write-PupLog "        ไม่พบไฟล์ตัวถอน $exe -> ข้าม (ถอนไปแล้ว?)" 'Yellow'; return }
  # msiexec /I = ติดตั้ง/repair -> เปลี่ยนเป็น /X ให้เป็นการถอน
  if ($exe -match 'msiexec') { $arg = $arg -replace '(?i)/I\s*\{', '/X{' }
  if ($Script:PxUnattended) {
    $silent = Get-PxSilentArgs $exe $arg
    if ($null -eq $silent) { Add-PupWarn "ตัวถอน $($Entry.DisplayName) ไม่รู้แบบเงียบ -> ไม่ได้ถอน (ถอนทาง VNC หน้า 22)"; return }
    $sec = $Script:PxUninstallTimeoutSec
    Invoke-PupAction "ถอนแบบเงียบ $($Entry.DisplayName) : $silent" {
      $sp = Start-Process -FilePath $exe -ArgumentList $silent -PassThru -WindowStyle Hidden -ErrorAction Stop
      if (-not $sp.WaitForExit($sec * 1000)) { try { $sp.Kill() } catch {}; throw "ตัวถอนไม่จบใน $sec วิ (kill แล้ว)" }
      if ($sp.ExitCode -notin 0, 3010) { throw "ตัวถอนจบด้วย exit $($sp.ExitCode)" }
    }
    $Script:PupTaskCache = $null
    return
  }
  Invoke-PupAction "เปิดตัวถอน $($Entry.DisplayName) (GUI)" {
    $sp = if ($arg) { Start-Process -FilePath $exe -ArgumentList $arg -PassThru -ErrorAction Stop } else { Start-Process -FilePath $exe -PassThru -ErrorAction Stop }
    $null = $sp.WaitForExit(900000)
    Write-Host ''
    Write-Host '>>> ถ้ายังมีหน้าต่างตัวถอนค้าง กดผ่านให้จบ (เลือกถอน / ไม่ repair / ไม่เก็บค่า) - หน้าเว็บที่เด้งปิดแท็บได้เลย' -ForegroundColor Yellow
    $null = Read-Host '>>> ตัวถอนปิดแล้ว กด Enter เพื่อไปต่อ'
  }
}
# ลำดับ: task -> service -> Run (ตัวปลุก) ก่อน แล้วค่อยหยุด process ไม่งั้นถูกเปิดกลับ ; หยุดเฉพาะ pid ที่อยู่ใน state (ไม่กวาด regex ทั้งเครื่อง)
function Invoke-PxCleanup($State, [switch]$KeepHostApp) {
  $it = @($State.Items)
  foreach ($i in @($it | Where-Object { $_.Kind -eq 'task' })) { Remove-PupTask $i.Ref }
  foreach ($i in @($it | Where-Object { $_.Kind -eq 'service' })) { Remove-PupService $i.Ref.Name }
  foreach ($i in @($it | Where-Object { $_.Kind -eq 'run' })) { Remove-PupRegValue $i.Ref.Key $i.Ref.Name }
  foreach ($i in @($it | Where-Object { $_.Kind -eq 'process' })) {
    $pp = [int]$i.Ref.ProcessId
    $cur = Get-Process -Id $pp -ErrorAction SilentlyContinue
    if (-not $cur) { continue }
    Invoke-PupAction ('หยุด process {0} pid={1} {2}' -f $cur.Name, $pp, $i.Where) { Stop-Process -Id $pp -Force -ErrorAction Stop } }
  foreach ($i in @($it | Where-Object { $_.Kind -eq 'folder' })) { Remove-PupPath $i.Where }
  # ไฟล์ SDK ใน folder ของ host: ลบเมื่อถอน host แล้ว (เศษ) ; -KeepHostApp ไม่ลบ เพราะ host อาจโหลด dll นั้นตอนเปิด
  foreach ($i in @($it | Where-Object { $_.Kind -eq 'hostfile' })) {
    if ($KeepHostApp) { Add-PupWarn "คงไฟล์ SDK ใน host ไว้ตาม -KeepHostApp: $($i.Where)" } else { Remove-PupPath $i.Where } }
  foreach ($i in @($it | Where-Object { $_.Kind -eq 'firewall' })) {
    $rn = $i.Where
    Invoke-PupAction "ลบ firewall rule $rn ($($i.Detail))" { Remove-NetFirewallRule -Name $rn -ErrorAction Stop } }
}
