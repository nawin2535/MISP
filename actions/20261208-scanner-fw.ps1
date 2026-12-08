<#
โปรแกรมเสริมของไดรเวอร์สแกนเนอร์ (FiWiaChecker.exe) รันตอน login แล้วเขียน EnableFirewall = 0
เอาออกจาก Run (export .reg ก่อน) แล้วเปิด firewall Private คืน ; ไดรเวอร์สแกนเนอร์ไม่ถูกถอน
ย้อนกลับ: reg import ไฟล์ .reg ใน BackupDir
#>
param([string]$ResultPath, [string]$BackupDir,
    [string[]]$RunKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'),
    [string]$Exe = "$env:windir\twain_32\fjscan32\FiWiaChecker.exe",
    [switch]$SkipFirewall)
$ErrorActionPreference = 'Stop'
function Find-Run { foreach ($k in $RunKeys) { if (Test-Path $k) { $i = Get-Item $k; foreach ($n in $i.GetValueNames()) { if ("$($i.GetValue($n))" -match 'FiWiaChecker\.exe') { [pscustomobject]@{ Key = $k; Name = $n } } } } } }
try {
    $sig = 'nofile'
    if (Test-Path -LiteralPath $Exe) {
        $s = Get-AuthenticodeSignature -LiteralPath $Exe
        $sig = "$($s.Status)" + $(if ("$($s.SignerCertificate.Subject)" -match 'PFU') { '/PFU' })
    }
    $hit = @(Find-Run)
    foreach ($h in $hit) {
        $f = Join-Path $BackupDir ('run-{0}-{1:yyyyMMddHHmmssfff}.reg' -f [array]::IndexOf($RunKeys, $h.Key), (Get-Date))
        & reg.exe export ($h.Key -replace '^(HK\w+):', '$1') $f /y | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $f)) { throw 'backup failed' }
        Remove-ItemProperty -Path $h.Key -Name $h.Name
    }
    $left = @(Find-Run).Count
    $fw = 'skip'
    if (-not $SkipFirewall) {
        Set-NetFirewallProfile -Profile Private -Enabled True
        $fw = "$((Get-NetFirewallProfile -Profile Private).Enabled)"
    }
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "sig=$sig run=$($hit.Count) left=$left fw=$fw"
    # ไม่เจอใน Run = มันเริ่มจากทางอื่น ต้องสืบต่อ ไม่นับว่าเสร็จ
    if ($hit.Count -eq 0 -or $left -or $fw -eq 'False') { exit 2 }
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
