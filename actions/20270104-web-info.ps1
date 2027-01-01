<#
อ่านอย่างเดียว: เครื่องที่เปิดเว็บผ่าน HTTP.sys / IIS เปิดไว้ทำอะไร มีคนใช้ไหม และติดอะไรถึงไม่ได้แพตช์ ก่อนตัดสินใจปิด
ผล: os = build , up = วันที่เปิดเครื่องต่อเนื่อง , q = port:โปรแกรมที่จอง HTTP.sys , w3 = สถานะ/การเริ่มของ IIS , mk = วันที่สร้างโฟลเดอร์ inetpub ,
     st = เว็บใน IIS (ชื่อ:port:ที่เก็บ:จำนวนแอป:มี web.config) , cp = ส่วนประกอบ IIS ที่ลง ,
     lg = log 30 ไฟล์ล่าสุด (ไฟล์/คำขอจากเครื่องอื่น/จำนวน IP/ตอบ 200/วันล่าสุด) , fw = กฎขาเข้าที่เปิด port นั้น ,
     wu = ติดตั้งสำเร็จล่าสุด/รหัสล้ม 3 ครั้งล่าสุด/รอ Restart/พื้นที่ว่าง GB
ไม่พิมพ์ชื่อผู้ใช้ / path / IP
#>
param([string]$ResultPath, [string]$BackupDir, [string]$TestRoot, [string]$TestQueue)
$ErrorActionPreference = 'Stop'
$Sys = if ($TestRoot) { $TestRoot.TrimEnd('\') + '\' } else { "$env:SystemDrive\" }
$Skip = @('2869', '5357', '5358', '5985', '10243', '10247', '47001')   # บริการของ Windows เอง มีทุกเครื่อง
function Get-Safe([string]$T, [int]$Max) { $x = $T -replace '[^A-Za-z0-9]'; $x.Substring(0, [Math]::Min($Max, $x.Length)) }
function Get-Queue {
    $raw = if ($TestQueue) { Get-Content -LiteralPath $TestQueue } else { & "$env:SystemRoot\System32\netsh.exe" http show servicestate view=requestq }
    $out = @(); $ids = @(); $ports = @()
    foreach ($l in @($raw) + 'Request queue name: end') {
        if ($l -match '^Request queue name:') {   # บรรทัดชื่อเดียวกันที่เยื้องเข้าไป = ใน URL group ไม่ใช่คิวใหม่
            if ($ports) {
                $n = @($ids | Select-Object -Unique | ForEach-Object { if ($TestQueue) { "p$_" } else { Get-Safe "$((Get-Process -Id $_ -ErrorAction SilentlyContinue).ProcessName)" 30 } } | Select-Object -Unique) -join '&'
                $out += @($ports | Select-Object -Unique | ForEach-Object { "${_}:$n" })
            }
            $ids = @(); $ports = @()
        }
        elseif ($l -match '(?i)^\s*(?:ID:\s*)?(\d+)\s*(?:,\s*image:.*)?$') { $ids += [int]$Matches[1] }
        elseif ($l -match '(?i)^\s*HTTPS?://(.+):(\d+)(:[^/]*)?/') { if ($Matches[2] -notin $Skip) { $ports += $Matches[2] } }
    }
    (@($out | Select-Object -Unique -First 8) -join '+')
}
function Get-Sites([string]$Cfg) {
    $x = New-Object Xml.XmlDocument; $x.XmlResolver = $null; $x.Load($Cfg)
    @($x.SelectNodes('//sites/site') | Select-Object -First 5 | ForEach-Object {
        $p = @($_.SelectNodes('bindings/binding') | ForEach-Object { ($_.bindingInformation -split ':')[-2] }) -join '&'
        $v = "$($_.SelectSingleNode('application[@path="/"]/virtualDirectory[@path="/"]').physicalPath)" -replace '(?i)%SystemDrive%\\', $Sys
        $k = if ($v -match '(?i)\\inetpub\\wwwroot\\?$') { 'default' } elseif ($v -match '(?i)\\(Program Files[^\\]*|ProgramData)\\([^\\]+)') { Get-Safe $Matches[2] 20 } else { 'other' }
        $wc = if ($v -and (Test-Path -LiteralPath (Join-Path $v 'web.config'))) { 'y' } else { 'n' }
        "$(Get-Safe $_.name 20):${p}:${k}:$($_.SelectNodes('application').Count):$wc"
    }) -join '+'
}
function Get-Log {
    $f = @(Get-ChildItem -Path (Join-Path $Sys 'inetpub\logs\LogFiles\W3SVC*\*.log') -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 30)
    if (-not $f) { return '0' }
    $n = 0; $ok = 0; $ips = @{}; $last = ''
    foreach ($one in $f) {
        $ic = $is = $ia = -1
        foreach ($l in (Get-Content -LiteralPath $one.FullName -TotalCount 20000)) {
            if ($l -like '#Fields:*') { $h = @($l.Substring(8).Trim() -split ' '); $ic = [Array]::IndexOf($h, 'c-ip'); $is = [Array]::IndexOf($h, 'sc-status'); $ia = [Array]::IndexOf($h, 's-ip'); continue }
            if ($l -like '#*' -or $ic -lt 0) { continue }
            $c = $l -split ' '
            if ($c[$ic] -in @('127.0.0.1', '::1') -or ($ia -ge 0 -and $c[$ic] -eq $c[$ia])) { continue }
            $n++; $ips[$c[$ic]] = 1
            if ($is -ge 0 -and $c[$is] -eq '200') { $ok++ }
            if ($c[0] -match '^\d{4}-\d\d-\d\d$' -and [string]::CompareOrdinal($c[0], $last) -gt 0) { $last = $c[0] }
        }
    }
    "$($f.Count)/$n/$($ips.Count)/$ok/$last"
}
function Get-Wu {
    $q = { param($Id, $Max) try { @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = $Id } -MaxEvents $Max -ErrorAction Stop) } catch { @() } }
    $s = @(& $q 19 40 | Where-Object { $_.Message -match 'KB\d{7}' -and $_.Message -notmatch 'KB2267602|KB4052623|KB890830' })
    $d = if ($s) { $s[0].TimeCreated.ToString('yyyyMMdd', [Globalization.CultureInfo]::InvariantCulture) } else { 'none' }
    $e = @(& $q 20 3 | ForEach-Object { if ($_.Message -match '0x[0-9A-Fa-f]{8}') { $Matches[0] } }) -join '&'
    $r = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    "$d/$e/$(if ($r) { 'reboot' } else { 'ok' })/$([int]((Get-PSDrive $env:SystemDrive.TrimEnd(':')).Free / 1GB))"
}
try {
    $q = try { Get-Queue } catch { 'na' }
    if ($TestQueue) { Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "q=$q"; exit 0 }
    $nt = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $up = [int]((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalDays
    $sv = Get-Service W3SVC -ErrorAction SilentlyContinue
    $w3 = if ($sv) { "$($sv.Status)/$($sv.StartType)" } else { 'none' }
    $pub = Join-Path $Sys 'inetpub'
    $mk = if (Test-Path -LiteralPath $pub) { (Get-Item -LiteralPath $pub).CreationTime.ToString('yyyyMMdd', [Globalization.CultureInfo]::InvariantCulture) } else { 'none' }
    $cfg = if ($TestRoot) { Join-Path $TestRoot 'applicationHost.config' } else { "$env:SystemRoot\System32\inetsrv\config\applicationHost.config" }
    $st = try { if (Test-Path -LiteralPath $cfg) { Get-Sites $cfg } else { 'none' } } catch { 'na' }
    $ck = Get-Item 'HKLM:\SOFTWARE\Microsoft\InetStp\Components' -ErrorAction SilentlyContinue
    $cp = if ($ck) { @($ck.GetValueNames() | Where-Object { $ck.GetValue($_) -eq 1 -and $_ -match '^(ASP|ASPNET\d*|NetFxExtensibility\d*|CGI|ISAPIExtensions|WebDAV|ManagementConsole|ManagementService|FTPServer|WindowsAuthentication|BasicAuthentication)$' } | Sort-Object) -join '+' } else { 'none' }
    $lg = try { Get-Log } catch { 'na' }
    $ports = @([regex]::Matches($q, '(?:^|\+)(\d+):') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
    $fw = try { @((New-Object -ComObject HNetCfg.FwPolicy2).Rules | Where-Object { $_.Enabled -and $_.Direction -eq 1 -and $_.Protocol -eq 6 -and @("$($_.LocalPorts)" -split ',' | Where-Object { $_ -in $ports }).Count } |
        ForEach-Object { if ($_.Action -eq 1) { 'Allow' } else { 'Block' } } | Group-Object | ForEach-Object { "$($_.Name)$($_.Count)" }) -join '&' } catch { 'na' }
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "os=$($nt.CurrentBuild).$($nt.UBR) up=$up q=$q w3=$w3 mk=$mk st=$st cp=$cp lg=$lg fw=$fw wu=$(Get-Wu)"
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
