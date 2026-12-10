<#
ถอน VMware Tools ที่ค้างบนเครื่องที่ไม่ใช่ VM ของ VMware (vmtoolsd crash ทุก logon -> Wazuh 61061 ; 10 ธ.ค. 69)
เป็น VMware VM จริง = ไม่แตะ ; ไม่สั่ง reboot (msi 3010 = สำเร็จ ไดรเวอร์หลุดตอน reboot รอบปกติ) ; log msi เก็บใน BackupDir
#>
param([string]$ResultPath, [string]$BackupDir)
$ErrorActionPreference = 'Stop'
try {
    $cs = Get-CimInstance Win32_ComputerSystem
    if ("$($cs.Manufacturer) $($cs.Model)" -match 'VMware') {
        Set-Content -LiteralPath $ResultPath -Encoding ascii -Value 'skip vmware-vm'
        exit 0
    }
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    $find = { @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq 'VMware Tools' -and $_.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$' }) }
    $app = & $find
    if (-not $app) {
        Set-Content -LiteralPath $ResultPath -Encoding ascii -Value 'not-installed'
        exit 0
    }
    $code = $app[0].PSChildName
    $ver = $app[0].DisplayVersion
    $log = Join-Path $BackupDir 'vmtools-uninstall.log'
    $p = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList "/x $code /qn /norestart REBOOT=ReallySuppress /l*v `"$log`"" -Wait -PassThru
    $rc = $p.ExitCode
    $left = (& $find).Count
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "ver=$ver msi=$rc left=$left"
    if ($rc -in 0, 3010 -and -not $left) { exit 0 }
    exit 2
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
