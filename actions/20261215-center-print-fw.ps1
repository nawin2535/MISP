<#
เครื่องกลางแชร์เครื่องพิมพ์ (ชื่อ agent มี center): เปิดขาเข้าที่การพิมพ์ผ่านเครือข่ายต้องใช้ (15 ธ.ค. 69)
ที่มา: Step 9 เปิด Windows Firewall ให้เครื่องที่เคยปิดไว้ -> เครื่องต่างวง / profile Public พิมพ์ผ่านเครื่องกลางไม่ได้
  515 LPD ; 445 + 139 แชร์ Windows ; 135 (RpcSs) + RPC port สุ่มของ spoolsv = Windows 11 พิมพ์ผ่าน RPC/TCP ก่อน 445
  135 / RPC ผูกกับ service ไม่เปิดช่วง 49152-65535 ทั้งช่วง ; UDP 137,138,5355 = หาเครื่องด้วยชื่อ ในวงเดียวกันเท่านั้น
ไม่เปิด / ปิด firewall เอง ; เครื่องที่ firewall ยังปิดอยู่ = วาง rule รอไว้ ; รันซ้ำได้ (ลบชื่อเดิมก่อนสร้าง)
ย้อนกลับ: Remove-NetFirewallRule -DisplayName 'Allow Universal Print*'
#>
param([string]$ResultPath, [string]$BackupDir)
$ErrorActionPreference = 'Stop'
$from = '172.16.0.0/16', '192.168.0.0/16', '10.0.0.0/8'
$sys = Join-Path $env:SystemRoot 'System32'
$rules = @(
    @{ DisplayName = 'Allow Universal Print LPD'; Protocol = 'TCP'; LocalPort = '515', '445', '139'; RemoteAddress = $from }
    @{ DisplayName = 'Allow Universal Print RPC-EPMap'; Protocol = 'TCP'; LocalPort = 'RPCEPMap'; RemoteAddress = $from; Program = "$sys\svchost.exe"; Service = 'RpcSs' }
    @{ DisplayName = 'Allow Universal Print Spooler'; Protocol = 'TCP'; LocalPort = 'RPC'; RemoteAddress = $from; Program = "$sys\spoolsv.exe"; Service = 'Spooler' }
    @{ DisplayName = 'Allow Universal Print SpoolerWorker'; Protocol = 'TCP'; LocalPort = 'RPC'; RemoteAddress = $from; Program = "$sys\spoolsvworker.exe" }
    @{ DisplayName = 'Allow Universal Print Name'; Protocol = 'UDP'; LocalPort = '137', '138', '5355'; RemoteAddress = 'LocalSubnet' }
)
$step = 'init'
try {
    foreach ($r in $rules) {
        $step = $r.DisplayName -replace '^.* ', ''
        Get-NetFirewallRule -DisplayName $r.DisplayName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        New-NetFirewallRule @r -Direction Inbound -Action Allow -Profile Any -Enabled True | Out-Null
    }
    $step = 'verify'
    $ok = @(Get-NetFirewallRule -DisplayName 'Allow Universal Print*' -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' -and "$($_.Action)" -eq 'Allow' }).Count
    $prof = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    $on = @($prof | Where-Object { "$($_.Enabled)" -eq 'True' }).Count
    # rule แบบ Block ชนะ Allow เสมอ ; AllowInboundRules False = โหมดบล็อกขาเข้าทั้งหมด
    $hard = @($prof | Where-Object { "$($_.AllowInboundRules)" -eq 'False' }).Count
    $block = @(Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -ErrorAction SilentlyContinue |
        Get-NetFirewallPortFilter | Where-Object { @($_.LocalPort) -match '^(515|445|139|135|RPC|RPCEPMap)$' }).Count
    $prn = try { @(Get-Printer | Where-Object { $_.Shared }).Count } catch { '?' }
    $lpd = "$((Get-Service LPDSVC -ErrorAction SilentlyContinue).Status)"
    if (-not $lpd) { $lpd = 'none' }
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "rules=$ok/$($rules.Count) fwon=$on/3 block=$block blockall=$hard shared=$prn lpd=$lpd"
    if ($ok -ge $rules.Count) { exit 0 }
    exit 2
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error $step line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
