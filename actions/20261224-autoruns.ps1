<#
จุดฝังตัวที่ inventory ของ Wazuh ไม่เก็บ: scheduled task / Run key / Startup / WMI / IFEO / Winlogon (อ่านอย่างเดียว ไม่ลบ / ไม่แก้)
ผล 1 บรรทัด ASCII ขึ้นการ์ด act[aut1 ...]:
  t= task , r= Run key , s= Startup , w= WMI consumer ที่รันคำสั่ง , i= IFEO debugger , l= Winlogon ถูกเปลี่ยน ; ok= อยู่ที่ผู้ใช้เขียนได้แต่ลายเซ็นถูกต้อง (นับ ไม่บอกชื่อ)
  แล้วตามด้วยชื่อไฟล์ของรายการที่น่าสงสัย สูงสุด 5 ชื่อ ; ไม่มีรายการ = clean ok=<n>
  err=<ส่วนที่อ่านไม่ได้> = ไม่รู้ ไม่ใช่สะอาด
ไม่พิมพ์ชื่อผู้ใช้ / path / argument
-TestCmd = ให้ test ถามตัวตัดสินทีละคำสั่ง ไม่อ่านเครื่อง
#>
param([string]$ResultPath, [string]$BackupDir, [string]$TestCmd = '')
$ErrorActionPreference = 'Stop'
$Writable = '(?i)^[a-z]:\\(users|programdata|perflogs|temp|windows\\temp|windows\\tasks|\$recycle\.bin)\\'
$Engine = '(?i)(^|\\)(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|msbuild|installutil|certutil|bitsadmin|curl|forfiles|conhost)(\.exe)?$'
$BadArg = '(?i)\s[-/]e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{16,}|frombase64|downloadstring|downloadfile|invoke-webrequest|\biwr\b|\biex\b|https?://|javascript:|vbscript:|\\users\\|\\programdata\\|\\temp\\|%(temp|appdata|localappdata|programdata|public)%|\.(vbs|vbe|js|jse|wsf|hta|scr)\b'
$Ours = '(?i)\\install-sysmon\\|\\ossec-agent\\'

function Split-Cmd([string]$Cmd) {
    $c = [Environment]::ExpandEnvironmentVariables("$Cmd").Trim()
    if ($c -match '^"([^"]+)"\s*(.*)$') { return @($Matches[1], $Matches[2]) }
    # ตัวเรียก script ไม่มีนามสกุล (mshta http://x/y.hta) : อย่าอ่าน argument เป็นชื่อไฟล์
    if ($c -match '^(\S+)\s+(.*)$' -and $Matches[1] -match $Engine) { return @(($c -split '\s+', 2)) }
    if ($c -match '(?i)^(.+?\.(exe|com|bat|cmd|ps1|vbs|js|scr|dll|hta|lnk))(\s+(.*))?$') { return @($Matches[1], "$($Matches[4])") }
    $p = $c -split '\s+', 2
    @($p[0], "$($p[1])")
}

# '' = ปกติ , 'signed' = อยู่ที่ผู้ใช้เขียนได้แต่ลายเซ็นถูกต้อง , 'bad' = น่าสงสัย
function Get-Verdict([string]$Cmd) {
    if (-not "$Cmd".Trim()) { return '' }
    $exe, $arg = Split-Cmd $Cmd
    if ("$exe $arg" -match $Ours) { return '' }
    if ($exe -match $Engine) { if (" $arg" -match $BadArg) { return 'bad' } else { return '' } }
    if ($exe -notmatch $Writable) { return '' }
    # alias ของแอปจาก Store (AppExecLink) เปิดอ่านตรงไม่ได้ ; ต้องเป็น reparse point จริง ไฟล์ธรรมดาในโฟลเดอร์นี้ยังถูกตรวจลายเซ็น
    if ($exe -match '(?i)\\Microsoft\\WindowsApps\\' -and ([IO.File]::GetAttributes($exe) -band [IO.FileAttributes]::ReparsePoint)) { return 'signed' }
    if ($exe -match '(?i)\.lnk$' -and (Test-Path -LiteralPath $exe)) {
        $to = (New-Object -ComObject WScript.Shell).CreateShortcut($exe)
        if ($to.TargetPath -and $to.TargetPath -notmatch '(?i)\.lnk$') { return (Get-Verdict "`"$($to.TargetPath)`" $($to.Arguments)") }
    }
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { return 'bad' }
    if ((Get-AuthenticodeSignature -LiteralPath $exe).Status -eq 'Valid') { return 'signed' }
    'bad'
}
if ($TestCmd) { "[$(Get-Verdict $TestCmd)]"; exit 0 }

$N = @{ t = 0; r = 0; s = 0; w = 0; i = 0; l = 0 }
$script:Signed = 0
$Names = New-Object System.Collections.Generic.List[string]
$ErrAt = New-Object System.Collections.Generic.List[string]
$Profiles = @(Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })

function Add-Name([string]$Cmd) {
    $exe, $arg = Split-Cmd $Cmd
    $leaf = $exe
    if ($exe -match $Engine -and $arg -match '(?i)([^\\/"\s]+\.(ps1|vbs|vbe|js|jse|wsf|hta|bat|cmd|dll|exe|scr))') { $leaf = "$(Split-Path $exe -Leaf)>$($Matches[1])" }
    else { $leaf = Split-Path $exe -Leaf }
    foreach ($p in $Profiles) { if ($p.Length -gt 2) { $leaf = $leaf -replace [regex]::Escape($p), 'USER' } }
    $leaf = $leaf -replace '[^A-Za-z0-9._>-]', '_'
    $leaf = $leaf.Substring(0, [Math]::Min(26, $leaf.Length))
    if (-not $Names.Contains($leaf)) { $Names.Add($leaf) }
}
function Step([string]$Kind, [scriptblock]$Read) {
    try {
        # ตัดสินทีละรายการ: อ่านไฟล์หนึ่งไม่ได้ต้องไม่ทำให้รายการที่เหลือหลุดการตรวจ
        foreach ($c in @(& $Read)) {
            $v = try { Get-Verdict $c } catch { $script:Why = "$($_.Exception.Message)"; 'bad' }
            switch ($v) { 'signed' { $script:Signed++ } 'bad' { $N[$Kind]++; Add-Name $c } }
        }
    } catch { $ErrAt.Add($Kind); $script:Why = "$($_.Exception.Message) line $($_.InvocationInfo.ScriptLineNumber)" }
}

Step 't' { foreach ($t in Get-ScheduledTask) { foreach ($a in $t.Actions) { if ($a.PSObject.Properties['Execute'] -and $a.Execute) { "`"$($a.Execute.Trim('"'))`" $($a.Arguments)" } } } }
Step 'r' {
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion', 'Registry::HKEY_USERS\*\SOFTWARE\Microsoft\Windows\CurrentVersion') {
        foreach ($i in @(Get-Item -Path "$k\Run", "$k\RunOnce" -ErrorAction SilentlyContinue)) { foreach ($v in $i.GetValueNames()) { "$($i.GetValue($v))" } }
    }
}
Step 's' {
    $sh = New-Object -ComObject WScript.Shell
    foreach ($f in @(Get-ChildItem -Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\*", "$env:SystemDrive\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*" -File -ErrorAction SilentlyContinue)) {
        if ($f.Name -eq 'desktop.ini') { continue }
        if ($f.Extension -eq '.lnk') { $l = $sh.CreateShortcut($f.FullName); if ($l.TargetPath) { "`"$($l.TargetPath)`" $($l.Arguments)" } } else { "`"$($f.FullName)`"" }
    }
}
# WMI / IFEO / Winlogon: มีค่า = ผิดปกติในตัว ไม่ต้องตัดสินจาก path
try {
    foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer)) { $N.w++; Add-Name "$($c.CommandLineTemplate)" }
    foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer)) { $N.w++; $Names.Add('wmi-script') }
} catch { $ErrAt.Add('w') }
try {
    foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue)) {
        $d = $k.GetValue('Debugger'); if ($d) { $N.i++; $Names.Add(('ifeo-' + ($k.PSChildName -replace '[^A-Za-z0-9._-]', '_'))) }
    }
    $w = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if ("$($w.Shell)".Trim() -ne 'explorer.exe') { $N.l++; $Names.Add('winlogon-shell') }
    if ("$($w.Userinit)".Trim().TrimEnd(',') -notmatch '(?i)^([a-z]:\\windows\\system32\\)?userinit(\.exe)?$') { $N.l++; $Names.Add('winlogon-userinit') }
} catch { $ErrAt.Add('i') }

$sum = ($N.Values | Measure-Object -Sum).Sum
$txt = if ($sum) { (('t', 'r', 's', 'w', 'i', 'l' | Where-Object { $N[$_] } | ForEach-Object { "$_=$($N[$_])" }) -join ' ') + " ok=$($script:Signed) " + (($Names | Select-Object -First 5) -join ',') } else { "clean ok=$($script:Signed)" }
if ($ErrAt.Count) { $txt += " err=$($ErrAt -join '')" }
Set-Content -LiteralPath $ResultPath -Encoding ascii -Value $txt
if ($ErrAt.Count) { if ($env:AUT_DEBUG) { $script:Why }; exit 1 }
exit 0
