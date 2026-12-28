# ============================================================================
# ssjmuk-task.ps1 - Main Task Scheduler Script
# ============================================================================
# Description: Main script that orchestrates Sysmon configuration updates
#              Designed to run daily at 10:00 AM via Windows Task Scheduler
#              Includes detailed logging, retry mechanism, and Discord notifications
# ============================================================================

#region Configuration
$ScriptPath = Split-Path -Parent $MyInvocation.MyCommand.Path
$LogDir = Join-Path $ScriptPath "logs"
$LogFile = Join-Path $LogDir "ssjmuk-task_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
$MaxRetries = 5
$RetryDelaySeconds = 60

# GitHub Configuration (fallback source)
$GitHubBaseUrl = "https://raw.githubusercontent.com/nawin2535/MISP/refs/heads/main"

# File server (primary source) - ตั้งค่าจริงใน Phase 2 (HTTP mirror ของ repo tree)
# ว่าง หรือมี "<host>" = ยังไม่ตั้ง -> ข้าม primary ไป GitHub ตรงๆ (zero-cost จนกว่าจะพร้อม)
# Phase 2 LIVE (2026-08-10): file server = primary, GitHub = fallback อัตโนมัติ
# hostname (decouple IP) - client resolve ผ่าน org DNS ที่ firewall. ย้าย server แก้ DNS อย่างเดียว
# ถ้าเครื่องใด reach/resolve ไม่ได้ -> timeout 10s -> fallback GitHub (เห็น Fetch Source:GitHub ใน Discord)
$FileServerBaseUrl = "http://cyberupdate-mdo.moph.go.th:19080"

# Discord Webhook
$DiscordWebhookUrl = "https://discord.com/api/webhooks/1485825229547901110/tGVBhaf47J26DYuWaxlaHvUzXF3iKop1TxqSCSFPUn_nEx-2iJTbMRctZfjgYrtMGaFY"

# Step 7: Wazuh Agent Upgrade Configuration
# ยกรุ่น = วาง MSI ใน wazuh/msi/ + แก้ 3 ค่านี้พร้อมกัน ; ห้ามใหม่กว่า manager
# MSI มาจาก file server ก่อน (เครื่องที่ยังไม่ login เน็ตก็อัปได้) ; pin SHA256 เพราะรันเป็น SYSTEM และ file server เป็น HTTP
$VersionWazuh   = "4.14.12"
$WazuhMsiSha256 = "771889B0E84B40CEF96A4C68AA449AB383423F4950C876A74991FA5399DA80EF"
$URL_Download   = "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.12-1.msi"

# Step 5: restart WazuhSvc = fim.db ตั้งต้นใหม่ (สแกนแรกหลัง start ไม่ออก alert) -> registry ที่ถูกแก้ระหว่างสแกนเช้า
# (resume จาก Fast Startup) กับ 10:00 หายจาก FIM (เคส 32.100 2 ธ.ค. 2569 ; วัด 3 ธ.ค. 2569: 57 เครื่องสแกนเช้าออก alert ได้)
# "dry-run" = คิดเหตุผลขึ้นการ์ดแต่ยัง restart ทุกรอบ ; "enforce" = restart เฉพาะเมื่อมีเหตุ (ท่อน AGENTRESTART)
# enforce 14 ธ.ค. 2569: dry-run 11-14 ธ.ค. would-skip 204 / restart 45 (pending 19, disconnected 16, Stopped 5, config 4, keepalive 1) ตรงเหตุที่ออกแบบทุกใบ
$Step5Mode = "enforce"

# Step 9: VNC helpdesk - รหัส/IP/port/Targets มาจาก Wazuh shared (agent group) ไม่อยู่ใน repo public
# ไม่มีไฟล์นี้ = ยังไม่เปิดใช้ -> ข้าม ; MSI pin SHA256 ใน deploy-vnc.ps1
$VncConfigPath = "${env:ProgramFiles(x86)}\ossec-agent\shared\ssjmuk-vnc.SECRET"
$VncMsiRelPath = "vnc/tightvnc-2.8.85-gpl-setup-64bit.msi"

# Step 10: Print Spooler watchdog (spoolsv ค้าง -> printer หาย / Excel ค้าง ; เคส 19 พ.ย. 2569)
# "install" = ลง/อัปเดต task ; "uninstall" = ถอด task ทั้งฟลีต (rollback) ; ramp อยู่ใน spooler-watchdog.ps1 ($EnforceAll)
$SpoolerWatchdogMode = "install"

# Step 11: client-hygiene.ps1 - Chrome/Edge updater, posture Windows Update, ถอน proxyware รายเครื่อง
# ramp / วันที่ / agent เป้าหมาย อยู่ในไฟล์นั้น ; "off" = ข้ามทั้ง step (rollback ทั้งฟลีต)
$ClientHygieneMode = "on"

# Scripts to download from GitHub before execution
$ScriptsToDownload = @(
    @{
        Name       = "update-sysmon-config"
        GitHubPath = "update-sysmon-config.ps1"
        LocalPath  = Join-Path $ScriptPath "update-sysmon-config.ps1"
        Required   = $true
    }
)

# Scripts to run (after downloading)
$ScriptsToRun = @(
    @{
        Name     = "update-sysmon-config"
        Path     = Join-Path $ScriptPath "update-sysmon-config.ps1"
        Required = $true
    }
)
#endregion

#region Logging
# Buffer เก็บ log ทั้งหมดสำหรับส่ง Discord ตอนจบ
$script:LogBuffer = [System.Collections.Generic.List[string]]::new()

# Step 7: เก็บ version info สำหรับแสดงใน Discord summary
$script:WazuhVersionInfo = $null   # e.g. "4.14.4 → upgraded to 4.14.5" หรือ "4.14.5 (up-to-date)"

# Step 9: ผล VNC สำหรับ Discord summary (SKIP / SUMMARY PASS / SUMMARY FAIL (n) / FAIL ... ; ต่อท้าย "- WARN firewall off: ..." ได้)
$script:VncInfo = $null

# Step 10: SUMMARY ของ spooler-watchdog.ps1 (สถานะ task, mode, สถิติ 24 ชม. ; มี WARN = ไอคอนเตือน)
$script:SpoolerInfo = $null

# Step 11: SUMMARY ของ client-hygiene.ps1 (browser / wu / px ; มี WARN = ไอคอนเตือน)
$script:HygieneInfo = $null

# Jitter ที่ launcher (run-ssjmuk-task.bat) สุ่มได้ - อ่านจาก last_jitter.txt เพื่อ log + Discord
$script:JitterInfo = $null

# CA trust: สถานะติดตั้ง CA (installed / already trusted / failed) สำหรับแสดงใน Discord summary
$script:CATrustInfo = $null

# นับ source ที่ดึงไฟล์สำเร็จ (FileServer/GitHub/Upstream) เพื่อโชว์ใน Discord summary
$script:FetchSources = @{}

function Write-Log {
    param(
        [Parameter(Mandatory=$true)]
        [string]$Message,
        [Parameter(Mandatory=$false)]
        [ValidateSet("INFO", "WARNING", "ERROR", "SUCCESS")]
        [string]$Level = "INFO"
    )

    $Timestamp  = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $LogMessage = "[$Timestamp] [$Level] $Message"

    $ColorMap = @{
        "INFO"    = "White"
        "WARNING" = "Yellow"
        "ERROR"   = "Red"
        "SUCCESS" = "Green"
    }
    Write-Host $LogMessage -ForegroundColor $ColorMap[$Level]

    try {
        Add-Content -Path $LogFile -Value $LogMessage -ErrorAction SilentlyContinue
    } catch {
        Write-Host "Failed to write to log file: $_" -ForegroundColor Red
    }

    # เพิ่มเข้า buffer (เก็บเฉพาะ WARNING/ERROR/SUCCESS เพื่อไม่ให้ยาวเกิน)
    if ($Level -ne "INFO") {
        $script:LogBuffer.Add($LogMessage)
    }
}
#endregion

#region Discord
# CARDLIMIT-BEGIN
# Discord ปฏิเสธทั้งการ์ด (HTTP 400) ถ้า field value เกิน 1024 ตัว -> การ์ดของเครื่องที่มีปัญหา (บรรทัดยาว) หายเงียบ
# หาเพดานต่อบรรทัดที่สูงที่สุดที่ทั้งการ์ดยังพอ : บรรทัดสั้นอยู่ครบ ที่ว่างที่เหลือเป็นของบรรทัดยาว (FolderACL อยู่บรรทัดสุดท้าย)
# (เดิมตัดเหลือ 120 ตายตัว ผล action ของ Step11 หายทั้งที่การ์ดยังว่างหลายร้อยตัว ; 21 ธ.ค. 2569)
function Limit-CardFieldText([string[]]$Lines, [int]$Max = 1000) {
    $text = $Lines -join "`n"
    if ($text.Length -le $Max) { return $text }
    $lm = $Max
    while ($lm -gt 40) {
        $sum = $Lines.Count - 1
        foreach ($l in $Lines) { $sum += [Math]::Min($l.Length, $lm) }
        if ($sum -le $Max) { break }
        $lm--
    }
    $text = ($Lines | ForEach-Object {
        if ($_.Length -le $lm) { return $_ }
        # WARN อยู่ท้ายบรรทัด = เหตุของไอคอนเตือน ต้องรอดการตัด ; ที่ว่างน้อยกว่า 120 = เก็บต้นบรรทัด (id / svclock) ก่อน
        $tail = ''
        $w = $_.IndexOf(' WARN ')
        if ($lm -ge 120 -and $w -gt 0 -and ($_.Length - $w) -le $lm / 3) { $tail = $_.Substring($w) }
        $_.Substring(0, $lm - 3 - $tail.Length) + '...' + $tail
    }) -join "`n"
    if ($text.Length -le $Max) { return $text }
    return $text.Substring(0, $Max - 3) + '...'
}
# CARDLIMIT-END

function Send-DiscordSummary {
    param(
        [Parameter(Mandatory=$true)]
        [bool]$OverallSuccess,
        [Parameter(Mandatory=$true)]
        [array]$Results
    )

    # Unicode escape - ไม่พึ่ง emoji literal ในไฟล์
    $iconOK   = [System.Char]::ConvertFromUtf32(0x2705)  # ✅
    $iconFail = [System.Char]::ConvertFromUtf32(0x274C)  # ❌
    $iconWarn = [System.Char]::ConvertFromUtf32(0x26A0) + [char]0xFE0F

    $StatusText = if ($OverallSuccess) { "SUCCESS" } else { "ERROR" }
    $TitleIcon  = if ($OverallSuccess) { $iconOK } else { $iconFail }
    $Title      = if ($OverallSuccess) { "Task completed successfully" } else { "Task completed with errors" }

    # สร้าง summary lines
    $SummaryLines = $Results | ForEach-Object {
        $icon = if ($_.Success) { $iconOK } else { $iconFail }
        $req  = if ($_.Required) { "(Required)" } else { "(Optional)" }
        $line = "$icon $($_.Name) $req"
        # เพิ่ม version info สำหรับ Step 7
        if ($_.Name -eq "Step7-UpgradeWazuhAgent" -and $script:WazuhVersionInfo) {
            $line += " [$script:WazuhVersionInfo]"
        }
        if ($_.Name -eq "Step5-RestartWazuhService" -and $script:Step5Info) {
            $line += " [$script:Step5Info]"
        }
        # เพิ่มสถานะติดตั้ง CA (installed / already trusted / failed)
        if ($_.Name -eq "CATrustDeploy" -and $script:CATrustInfo) {
            $line += " [$script:CATrustInfo]"
        }
        if ($_.Name -eq "Step9-DeployVnc" -and $script:VncInfo) {
            # ติดตั้งผ่านแต่ firewall ปิด = รายการงาน helpdesk (ค้น "firewall off" ใน Discord) ไม่ใช่ FAIL
            if ($_.Success -and $script:VncInfo -match 'WARN') { $line = "$iconWarn $($_.Name) $req" }
            $line += " [$script:VncInfo]"
        }
        if ($_.Name -eq "Step10-SpoolerWatchdog" -and $script:SpoolerInfo) {
            if ($_.Success -and $script:SpoolerInfo -match 'WARN') { $line = "$iconWarn $($_.Name) $req" }
            $line += " [$script:SpoolerInfo]"
        }
        if ($_.Name -eq "Step11-ClientHygiene" -and $script:HygieneInfo) {
            if ($_.Success -and $script:HygieneInfo -match 'WARN') { $line = "$iconWarn $($_.Name) $req" }
            $line += " [$script:HygieneInfo]"
        }
        if ($_.Name -eq "FolderACL" -and $script:FolderAclInfo) {
            # ซ่อมสำเร็จ = ผ่านแต่ต้องเห็น (ค้นต้นเหตุรายเครื่อง)
            if ($_.Success -and $script:FolderAclInfo -match '^repaired|old:') { $line = "$iconWarn $($_.Name) $req" }
            $line += " [$script:FolderAclInfo]"
        }
        $line
    }

    # เพิ่ม WARNING/ERROR/SUCCESS log (จำกัด 10 บรรทัด)
    $ImportantLogs = $script:LogBuffer | Select-Object -Last 10

    # ดึง IPv4 address จาก adapter ที่ Up และไม่ใช่ loopback
    <# $IPAddress = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceAlias -notmatch 'Loopback' -and $_.IPAddress -ne '127.0.0.1' } |
        Select-Object -First 1).IPAddress #>
    $IPAddress = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -like '192.168.*' -and ($_.InterfaceAlias -like 'wi*' -or $_.InterfaceAlias -like 'ether*') } | Select-Object -First 1).IPAddress
    if (-not $IPAddress) {
        # not use in org network
        $IPAddress = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -like 'wi*' } | Select-Object -First 1).IPAddress

        if (-not $IPAddress) {$IPAddress = "N/A" }
    
    }

    # ดึง Wazuh Agent Name จาก ossec.conf
    $OssecConf    = "${env:ProgramFiles(x86)}\ossec-agent\ossec.conf"
    $AgentName    = "N/A"
    if (Test-Path $OssecConf) {
        try {
            $ConfContent = Get-Content -Path $OssecConf -Raw -ErrorAction Stop
            if ($ConfContent -match '<agent_name>([^<]+)</agent_name>') {
                $AgentName = $Matches[1].Trim()
            }
        } catch {
            $AgentName = "N/A"
        }
    }

    $Fields = @(
        @{
            name   = "Computer"
            value  = "``$env:COMPUTERNAME``"
            inline = $true
        },
        @{
            name   = "IP Address"
            value  = "``$IPAddress``"
            inline = $true
        },
        @{
            name   = "User"
            value  = "``$env:USERNAME``"
            inline = $true
        },
        @{
            name   = "Agent Name"
            value  = "``$AgentName``"
            inline = $false
        },
        @{
            name   = "Time"
            value  = "``$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')``"
            inline = $true
        },
        @{
            name   = "Jitter"
            value  = "``$(if ($script:JitterInfo) { if ($script:JitterInfo -eq 'skip') { 'skipped (manual/non-SYSTEM)' } else { "$($script:JitterInfo) sec" } } else { 'N/A' })``"
            inline = $true
        },
        @{
            name   = "Fetch Source"
            value  = "``$(if ($script:FetchSources.Count -gt 0) { ($script:FetchSources.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Key):$($_.Value)" }) -join '  ' } else { 'N/A' })``"
            inline = $true
        },
        @{
            name   = "Step Results"
            value  = (Limit-CardFieldText @($SummaryLines))
            inline = $false
        }
    )

    if ($ImportantLogs.Count -gt 0) {
        $logText = ($ImportantLogs -join "`n")
        if ($logText.Length -gt 1000) {
            $logText = $logText.Substring($logText.Length - 1000)
        }
        $Fields += @{
            name   = "Recent Warnings/Errors"
            value  = "``````$logText``````"
            inline = $false
        }
    }

    $ColorMap = @{
        "SUCCESS" = 3066993
        "ERROR"   = 15158332
    }

    $Payload = @{
        username = "SSJMUK Monitor"
        embeds   = @(
            @{
                title       = "$TitleIcon $Title"
                description = "Daily Sysmon Config Update Task Summary"
                color       = $ColorMap[$StatusText]
                fields      = $Fields
                footer      = @{ text = "SSJMUK Cyber Update Task" }
            }
        )
    } | ConvertTo-Json -Depth 10

    try {
        Invoke-RestMethod `
            -Uri $DiscordWebhookUrl `
            -Method Post `
            -ContentType "application/json; charset=utf-8" `
            -Body ([System.Text.Encoding]::UTF8.GetBytes($Payload)) `
            -ErrorAction Stop
        Write-Log "Discord summary sent" "INFO"
    } catch {
        Write-Log "Failed to send Discord summary: $($_.Exception.Message)" "WARNING"
    }
}
#endregion

#region Functions
function Test-InternetConnection {
    param([int]$TimeoutSeconds = 5)
    # Primary: FileServer over HTTP (แหล่ง update จริง; plain HTTP ไม่โดน SSL-inspect
    # -> ผ่านได้แม้เครื่องยังไม่มี CA ใต้ deep-inspection). กัน false "no internet"
    # ที่เคยทำ task deadlock ก่อน CATrustDeploy จะลง CA ได้
    if ($FileServerBaseUrl -and ($FileServerBaseUrl.Trim() -ne "") -and ($FileServerBaseUrl -notmatch '<host>')) {
        try {
            Invoke-WebRequest -Uri "$FileServerBaseUrl/run-ssjmuk-task.bat" -Method Head -TimeoutSec $TimeoutSeconds -UseBasicParsing -ErrorAction Stop | Out-Null
            return $true
        } catch { }
    }
    # Fallback: HTTPS (ต้องมี CA ถ้าอยู่ใต้ deep-inspection)
    try {
        Invoke-WebRequest -Uri "https://www.google.com" -Method Head -TimeoutSec $TimeoutSeconds -UseBasicParsing -ErrorAction Stop | Out-Null
        return $true
    } catch {
        Write-Log "Internet connection test failed: $_" "WARNING"
        return $false
    }
}

function Invoke-ScriptWithRetry {
    param(
        [Parameter(Mandatory=$true)]  [string]$ScriptPath,
        [Parameter(Mandatory=$true)]  [string]$ScriptName,
        [Parameter(Mandatory=$false)] [int]$MaxRetries = 5,
        [Parameter(Mandatory=$false)] [int]$RetryDelaySeconds = 60
    )

    $Attempt = 0
    $Success = $false

    while ($Attempt -lt $MaxRetries -and -not $Success) {
        $Attempt++
        Write-Log "Attempting to run script: $ScriptName (Attempt $Attempt/$MaxRetries)" "INFO"

        if (-not (Test-Path $ScriptPath)) {
            Write-Log "Script file not found: $ScriptPath" "ERROR"
            return $false
        }

        if ($ScriptName -like "*update*" -or $ScriptName -like "*download*") {
            if (-not (Test-InternetConnection)) {
                Write-Log "No internet connection. Waiting $RetryDelaySeconds seconds..." "WARNING"
                if ($Attempt -lt $MaxRetries) {
                    Start-Sleep -Seconds $RetryDelaySeconds
                    continue
                } else {
                    Write-Log "Max retries reached. Internet still unavailable." "ERROR"
                    return $false
                }
            }
        }

        try {
            $OriginalPolicy = Get-ExecutionPolicy -Scope Process
            Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force -ErrorAction SilentlyContinue

            Write-Log "Executing: $ScriptPath" "INFO"
            $Output   = & $ScriptPath 2>&1
            $ExitCode = $LASTEXITCODE

            Set-ExecutionPolicy -ExecutionPolicy $OriginalPolicy -Scope Process -Force -ErrorAction SilentlyContinue

            if ($Output) {
                foreach ($Line in $Output) {
                    Write-Log "  [$ScriptName] $Line" "INFO"
                }
            }

            if ($ExitCode -eq 0 -or $null -eq $ExitCode) {
                Write-Log "Script '$ScriptName' completed successfully" "SUCCESS"
                $Success = $true
            } else {
                Write-Log "Script '$ScriptName' exited with code: $ExitCode" "ERROR"
                if ($Attempt -lt $MaxRetries) {
                    Write-Log "Waiting $RetryDelaySeconds seconds before retry..." "WARNING"
                    Start-Sleep -Seconds $RetryDelaySeconds
                }
            }
        } catch {
            Write-Log "Error executing '$ScriptName': $($_.Exception.Message)" "ERROR"
            if ($Attempt -lt $MaxRetries) {
                Write-Log "Waiting $RetryDelaySeconds seconds before retry..." "WARNING"
                Start-Sleep -Seconds $RetryDelaySeconds
            }
        }
    }

    if (-not $Success) {
        Write-Log "Failed to execute '$ScriptName' after $MaxRetries attempts" "ERROR"
    }

    return $Success
}

function Initialize-Logging {
    if (-not (Test-Path $LogDir)) {
        try {
            New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
            Write-Log "Created log directory: $LogDir" "INFO"
        } catch {
            Write-Host "Failed to create log directory: $_" -ForegroundColor Red
            $script:LogFile = Join-Path $ScriptPath "ssjmuk-task_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
        }
    }

    Write-Log "========================================" "INFO"
    Write-Log "Task started: ssjmuk-task.ps1" "INFO"
    Write-Log "Computer: $env:COMPUTERNAME | User: $env:USERNAME" "INFO"
    Write-Log "Script path: $ScriptPath" "INFO"
    Write-Log "Log file: $LogFile" "INFO"
    Write-Log "========================================" "INFO"
}

function Cleanup-OldLogs {
    param([int]$DaysToKeep = 30)
    try {
        $CutoffDate = (Get-Date).AddDays(-$DaysToKeep)
        $OldLogs = Get-ChildItem -Path $LogDir -Filter "ssjmuk-task_*.log" | Where-Object { $_.LastWriteTime -lt $CutoffDate }
        if ($OldLogs) {
            $Count = ($OldLogs | Measure-Object).Count
            $OldLogs | Remove-Item -Force
            Write-Log "Cleaned up $Count old log file(s) (older than $DaysToKeep days)" "INFO"
        }
    } catch {
        Write-Log "Failed to cleanup old logs: $_" "WARNING"
    }
}

# ============================================================================
# Download with file-server primary + GitHub fallback + atomic group commit
# ----------------------------------------------------------------------------
# ปลอดภัยกับ deploy 80+ เครื่อง: ไฟล์ partial/เสีย ไม่มีทางไปทับตัวจริง
# (stage -> integrity verify -> commit เท่านั้น) + atomic ต่อกลุ่มไฟล์ที่ dependent กัน
# ============================================================================

# ตรวจไฟล์ที่โหลดมาว่า "สมบูรณ์+ใช้ได้" ก่อนยอมให้ commit
function Test-DownloadedFile {
    param(
        [Parameter(Mandatory=$true)]  [string]$Path,
        [Parameter(Mandatory=$false)] [int]$MinBytes = 500,
        [Parameter(Mandatory=$false)] [string]$EndMarker = $null,
        [Parameter(Mandatory=$false)] [bool]$IsPowerShell = $false
    )

    if (-not (Test-Path $Path)) { return $false }
    $len = (Get-Item $Path).Length
    if ($len -lt $MinBytes) {
        Write-Log "Integrity: too small ($len < $MinBytes bytes) - rejecting" "WARNING"
        return $false
    }

    $content = Get-Content -Path $Path -Raw -ErrorAction SilentlyContinue
    if ([string]::IsNullOrWhiteSpace($content)) {
        Write-Log "Integrity: empty/whitespace content - rejecting" "WARNING"
        return $false
    }

    # กัน HTML error page ที่ถูก serve เป็น HTTP 200 (429 page / captive portal / proxy)
    $head = $content.Substring(0, [Math]::Min(512, $content.Length))
    if ($head -match '(?i)<!DOCTYPE|<html|<head\b|<body\b|Too Many Requests|Rate limit') {
        Write-Log "Integrity: looks like HTML/error page - rejecting" "WARNING"
        return $false
    }

    # กัน truncation: end-marker ต้องอยู่ในช่วงท้ายไฟล์ (พิสูจน์ว่าโหลดถึงจบจริง)
    if ($EndMarker) {
        $tailLen = [Math]::Min(400, $content.Length)
        $tail = $content.Substring($content.Length - $tailLen)
        if ($tail -notmatch [regex]::Escape($EndMarker)) {
            Write-Log "Integrity: end-marker '$EndMarker' not found in tail - possible truncation" "WARNING"
            return $false
        }
    }

    # full parse (ไม่ใช่แค่ tokenize) จับ brace ไม่ครบจาก truncation กลาง function
    if ($IsPowerShell) {
        $tokens = $null; $perr = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput($content, [ref]$tokens, [ref]$perr)
        if ($perr -and $perr.Count -gt 0) {
            Write-Log "Integrity: PowerShell parse errors ($($perr.Count)) - rejecting" "WARNING"
            return $false
        }
    }

    return $true
}

# โหลด 1 ไฟล์ลง .tmp (primary file server -> fallback GitHub) + verify. ไม่แตะ target เด็ดขาด
# คืน path ของ .tmp ที่ verify ผ่าน หรือ $null ถ้าทุก source fail
function Get-StagedDownload {
    param(
        [Parameter(Mandatory=$true)]  [string]$RelPath,
        [Parameter(Mandatory=$true)]  [string]$TargetPath,
        [Parameter(Mandatory=$false)] [int]$MinBytes = 500,
        [Parameter(Mandatory=$false)] [string]$EndMarker = $null,
        [Parameter(Mandatory=$false)] [bool]$IsPowerShell = $false,
        [Parameter(Mandatory=$false)] [int]$GitHubRetries = 5,
        [Parameter(Mandatory=$false)] [int]$RetryDelaySeconds = 10,
        [Parameter(Mandatory=$false)] [string]$AbsoluteUrl = $null   # ไฟล์จาก repo/host อื่น (เช่น action-script upstream): source เดียว ไม่ผ่าน base URL
    )

    $TempPath = "$TargetPath.tmp"
    if (Test-Path $TempPath) { Remove-Item $TempPath -Force -ErrorAction SilentlyContinue }

    # สร้างลำดับ source
    $sources = @()
    if ($AbsoluteUrl) {
        # ไฟล์ upstream คนละ repo -> source เดียว (GitHub-only) แต่ยังผ่าน stage+integrity เหมือนกัน
        $sources += @{ Name = "Upstream"; Url = $AbsoluteUrl; TimeoutSec = 60; Retries = $GitHubRetries }
    } else {
        # primary (file server) เฉพาะเมื่อตั้งค่าจริงแล้ว, ตามด้วย GitHub เสมอ
        if ($FileServerBaseUrl -and ($FileServerBaseUrl.Trim() -ne "") -and ($FileServerBaseUrl -notmatch '<host>')) {
            # รอบนี้เคยโหลดจาก file server ได้ = อยู่ในสำนักงาน -> พลาดไฟล์เดียวให้ลองซ้ำ ; เครื่องนอกสำนักงานไม่ต้องเสียเวลารอ
            $fsTries = if ($script:FetchSources -and $script:FetchSources.ContainsKey("FileServer")) { 2 } else { 1 }
            $sources += @{ Name = "FileServer"; Url = "$FileServerBaseUrl/$RelPath"; TimeoutSec = 10; Retries = $fsTries; Delay = 3 }
        }
        $sources += @{ Name = "GitHub"; Url = "$GitHubBaseUrl/$RelPath"; TimeoutSec = 60; Retries = $GitHubRetries }
    }

    foreach ($src in $sources) {
        for ($attempt = 1; $attempt -le $src.Retries; $attempt++) {
            Write-Log "Fetch '$RelPath' <- $($src.Name) (attempt $attempt/$($src.Retries))" "INFO"
            try {
                if (Test-Path $TempPath) { Remove-Item $TempPath -Force -ErrorAction SilentlyContinue }
                $ProgressPreference = 'SilentlyContinue'
                Invoke-WebRequest -Uri $src.Url -OutFile $TempPath -UseBasicParsing -TimeoutSec $src.TimeoutSec -ErrorAction Stop

                if (Test-DownloadedFile -Path $TempPath -MinBytes $MinBytes -EndMarker $EndMarker -IsPowerShell $IsPowerShell) {
                    $kb = [math]::Round((Get-Item $TempPath).Length/1KB, 2)
                    Write-Log "Fetched+validated '$RelPath' <- $($src.Name) ($kb KB)" "SUCCESS"
                    if (-not $script:FetchSources.ContainsKey($src.Name)) { $script:FetchSources[$src.Name] = 0 }
                    $script:FetchSources[$src.Name]++
                    return $TempPath
                }
                Write-Log "Integrity check failed for '$RelPath' <- $($src.Name)" "WARNING"
            } catch {
                Write-Log "Fetch '$RelPath' <- $($src.Name) failed: $($_.Exception.Message)" "WARNING"
            }
            if ($attempt -lt $src.Retries) { Start-Sleep -Seconds $(if ($src.Delay) { $src.Delay } else { $RetryDelaySeconds }) }
        }
    }

    if (Test-Path $TempPath) { Remove-Item $TempPath -Force -ErrorAction SilentlyContinue }
    Write-Log "All sources failed for '$RelPath'" "ERROR"
    return $null
}

# อัปเดตกลุ่มไฟล์แบบ all-or-nothing: stage ทุกไฟล์ก่อน -> ครบ valid ค่อย commit พร้อมกัน
# ถ้าขาดตัวใด = ไม่ commit เลย คงชุดเดิม (consistent + live). commit มี .prev rollback กันล้มกลางคัน
# คืน $true ถ้ากลุ่มอยู่ในสภาพใช้งานได้ (commit ใหม่ทั้งกลุ่ม หรือ คงของเดิมครบทั้งกลุ่ม)
function Invoke-AtomicGroupUpdate {
    param(
        [Parameter(Mandatory=$true)] [string]$GroupName,
        [Parameter(Mandatory=$true)] [array]$Items
    )

    Write-Log "Atomic group '$GroupName': staging $($Items.Count) file(s)..." "INFO"

    $staged = @()
    $allStaged = $true
    foreach ($it in $Items) {
        $tmp = Get-StagedDownload -RelPath $it.RelPath -TargetPath $it.TargetPath `
            -MinBytes $it.MinBytes -EndMarker $it.EndMarker -IsPowerShell $it.IsPowerShell `
            -GitHubRetries $MaxRetries -RetryDelaySeconds $RetryDelaySeconds `
            -AbsoluteUrl $it.AbsoluteUrl
        if ($tmp) {
            $staged += @{ Tmp = $tmp; Target = $it.TargetPath }
        } else {
            $allStaged = $false
        }
    }

    if (-not $allStaged) {
        # ทิ้ง staged ที่ได้มาบางส่วน - ไม่ commit อะไรเลย
        foreach ($s in $staged) { if (Test-Path $s.Tmp) { Remove-Item $s.Tmp -Force -ErrorAction SilentlyContinue } }

        $missing = @($Items | Where-Object { -not (Test-Path $_.TargetPath) })
        if ($missing.Count -eq 0) {
            Write-Log "Group '$GroupName': update incomplete -> keeping existing consistent set (no partial commit)" "WARNING"
            return $true
        }
        Write-Log "Group '$GroupName': FAILED and missing on disk: $(($missing | ForEach-Object { $_.RelPath }) -join ', ')" "ERROR"
        return $false
    }

    # ครบทุกไฟล์ valid -> commit พร้อม .prev backup เพื่อ rollback ถ้าล้มกลางคัน
    $committed = @()   # ไฟล์ที่ move ทับ target สำเร็จแล้ว (สำหรับ rollback)
    $backups   = @()   # .prev ทุกตัวที่สร้าง (สำหรับเก็บกวาด - track แยกกัน commit สำเร็จหรือไม่)
    $commitOk = $true
    foreach ($s in $staged) {
        $bak = "$($s.Target).prev"
        $hadBackup = $false
        try {
            if (Test-Path $s.Target) {
                Copy-Item -Path $s.Target -Destination $bak -Force -ErrorAction Stop
                $backups += $bak
                $hadBackup = $true
            }
            Move-Item -Path $s.Tmp -Destination $s.Target -Force -ErrorAction Stop
            $committed += @{ Target = $s.Target; Backup = $(if ($hadBackup) { $bak } else { $null }) }
        } catch {
            $commitOk = $false
            Write-Log "Group '$GroupName': COMMIT FAILED for $($s.Target): $($_.Exception.Message)" "ERROR"
            break
        }
    }

    if (-not $commitOk) {
        # rollback ไฟล์ที่ move ทับไปแล้ว: มี .prev = คืนของเดิม, ไม่มี (target เพิ่งถูกสร้าง) = ลบทิ้งให้กลับเป็นไม่มี
        foreach ($c in $committed) {
            if ($c.Backup -and (Test-Path $c.Backup)) {
                Copy-Item -Path $c.Backup -Destination $c.Target -Force -ErrorAction SilentlyContinue
                Write-Log "Rolled back $($c.Target) from .prev" "WARNING"
            } elseif (-not $c.Backup) {
                Remove-Item -Path $c.Target -Force -ErrorAction SilentlyContinue
                Write-Log "Rolled back (removed newly-created) $($c.Target)" "WARNING"
            }
        }
        foreach ($s in $staged) { if (Test-Path $s.Tmp) { Remove-Item $s.Tmp -Force -ErrorAction SilentlyContinue } }
        foreach ($b in $backups) { if (Test-Path $b) { Remove-Item $b -Force -ErrorAction SilentlyContinue } }
        return $false
    }

    # commit สำเร็จ - เก็บกวาด .prev ทั้งหมด
    foreach ($b in $backups) { if (Test-Path $b) { Remove-Item $b -Force -ErrorAction SilentlyContinue } }
    Write-Log "Group '$GroupName': committed $($committed.Count) file(s) atomically" "SUCCESS"
    return $true
}

function Download-AllScripts {
    Write-Log "========================================" "INFO"
    Write-Log "Downloading config scripts (file server -> GitHub)..." "INFO"
    Write-Log "========================================" "INFO"

    # sysmon-config เป็นไฟล์อิสระ (ไม่ผูกกับ block-malicious/DFIR) -> กลุ่มเดี่ยว
    # EndMarker '# EOF-SENTINEL-SSJMUK' ต้องคงอยู่ท้ายไฟล์ source เสมอ (ห้ามลบ - ใช้จับ truncation)
    $items = @()
    foreach ($Script in $ScriptsToDownload) {
        $items += @{
            RelPath      = $Script.GitHubPath
            TargetPath   = $Script.LocalPath
            MinBytes     = 800
            EndMarker    = '# EOF-SENTINEL-SSJMUK'
            IsPowerShell = $true
        }
    }

    return (Invoke-AtomicGroupUpdate -GroupName "config-scripts" -Items $items)
}

function Invoke-Step4-DownloadActiveResponse {
    Write-Log "========================================" "INFO"
    Write-Log "Step 4: Download Active Response scripts" "INFO"
    Write-Log "========================================" "INFO"

    $SystemDrive = (Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Root -match '^[A-Z]:\\$' } | Select-Object -First 1).Root -replace ':\\', ''
    if (-not $SystemDrive) {
        $SystemDrive = "C"
        Write-Log "Could not detect system drive, defaulting to C:" "WARNING"
    }

    $ActiveResponsePath = "${SystemDrive}:\Program Files (x86)\ossec-agent\active-response\bin"

    if (-not (Test-Path $ActiveResponsePath)) {
        Write-Log "Active Response directory not found: $ActiveResponsePath" "WARNING"
        Write-Log "Wazuh Agent may not be installed. Skipping Step 4." "WARNING"
        return $false
    }

    Write-Log "Active Response Path: $ActiveResponsePath" "INFO"

    # action-script.bat = AR entry point ที่ Wazuh เรียกจริง -> ต้อง stage+integrity กัน 200-with-garbage
    # ดึงผ่าน pattern มาตรฐาน FileServer -> GitHub(nawin2535) เหมือนไฟล์อื่น
    # (เดิมผูก AbsoluteUrl ไป cti-misp ตายตัว = วิ่ง GitHub ทุกรอบไม่ผ่าน file server;
    #  wrapper สั้น content เหมือนกัน verify แล้ว -> ย้ายมา mirror path ปลอดภัย fallback GitHub ได้)
    # ไม่ใส่ EndMarker เพราะเป็น wrapper สั้น (MinBytes + HTML-reject จับ error page พอ)
    $asItems = @(
        @{
            RelPath      = "wazuh/active-response/bin/action-script.bat"
            TargetPath   = (Join-Path $ActiveResponsePath "action-script.bat")
            MinBytes     = 100
            EndMarker    = $null
            IsPowerShell = $false
        }
    )
    $asOk = Invoke-AtomicGroupUpdate -GroupName "action-script" -Items $asItems
    if (-not $asOk) {
        Write-Log "action-script.bat not in usable state - see log above" "ERROR"
        return $false
    }

    # block-malicious.ps1 + Invoke-DFIRCollection.ps1 = coupled pair
    # (block-malicious launch DFIR เป็น background job -> ห้ามได้เวอร์ชันไม่ตรงกัน)
    # => atomic group: ครบทั้งคู่ valid ค่อย commit พร้อมกัน, ขาดตัวใด = คงชุดเดิม
    $DFIRScriptDir  = "C:\install-sysmon"
    if (-not (Test-Path $DFIRScriptDir)) {
        New-Item -ItemType Directory -Path $DFIRScriptDir -Force | Out-Null
        Write-Log "Created directory: $DFIRScriptDir" "INFO"
    }

    $arItems = @(
        @{
            RelPath      = "wazuh/active-response/bin/block-malicious.ps1"
            TargetPath   = (Join-Path $ActiveResponsePath "block-malicious.ps1")
            MinBytes     = 8000
            EndMarker    = 'AR SCRIPT ENDED'          # sentinel เดิมของไฟล์ (ท้าย: Log-Detail ... ENDED) ห้ามลบ
            IsPowerShell = $true
        },
        @{
            RelPath      = "Invoke-DFIRCollection.ps1"
            TargetPath   = (Join-Path $DFIRScriptDir "Invoke-DFIRCollection.ps1")
            MinBytes     = 6000
            EndMarker    = '# EOF-SENTINEL-SSJMUK'   # ต้องคงท้ายไฟล์ source เสมอ (ห้ามลบ)
            IsPowerShell = $true
        }
    )

    $arOk = Invoke-AtomicGroupUpdate -GroupName "active-response" -Items $arItems
    if (-not $arOk) {
        Write-Log "Active Response (block-malicious/DFIR) not in usable state - see log above" "ERROR"
        return $false
    }

    # ssjmuk-isolate = กักเครื่องแบบคนสั่ง (Wi-Fi containment A4 ; AR "!ssjmuk-isolate.cmd" ไม่ผูก rule)
    # group แยก: ไฟล์นี้เสีย/ดึงไม่ได้ ต้องไม่ทำให้ block-malicious/DFIR ค้างรุ่นเก่า -> แค่ ERROR ไม่ return false
    $isoItems = @(
        @{
            RelPath      = "wazuh/active-response/bin/ssjmuk-isolate.cmd"
            TargetPath   = (Join-Path $ActiveResponsePath "ssjmuk-isolate.cmd")
            MinBytes     = 150
            EndMarker    = $null
            IsPowerShell = $false
        },
        @{
            RelPath      = "wazuh/active-response/bin/ssjmuk-isolate.ps1"
            TargetPath   = (Join-Path $ActiveResponsePath "ssjmuk-isolate.ps1")
            MinBytes     = 6000
            EndMarker    = '# ISOLATE SCRIPT ENDED'   # ต้องคงท้ายไฟล์ source เสมอ (ห้ามลบ)
            IsPowerShell = $true
        }
    )
    if (-not (Invoke-AtomicGroupUpdate -GroupName "isolate" -Items $isoItems)) {
        Write-Log "ssjmuk-isolate not in usable state - manual isolation (A4) unavailable on this host" "ERROR"
    }

    Write-Log "Step 4 completed successfully" "SUCCESS"
    return $true
}

# ============================================================================
# Self-heal: ให้ scheduled task "SSJMUK Cyber Update" ฟื้นเองผ่าน Wazuh agent
# (anchor นอก Task Scheduler - WazuhSvc รอด task deletion). ทำ 2 อย่าง:
#   1. ดึง guard.ps1 + setup-task-scheduler.ps1 (atomic group แยก = fetch fail ไม่ block
#      sysmon-config). บังคับ pull setup มาด้วย = เครื่องที่ไฟล์หาย/เก่า ก็กู้ task ได้
#      (guard เรียก setup สร้าง task คืน - ต้องมีคู่กัน จึง atomic ทั้งคู่)
#   2. แทรก local wodle เข้า ossec.conf ถ้ายังไม่มี (idempotent, ไม่ restart)
# ไม่ restart เอง - วางก่อน Step5 : ossec.conf ใหม่กว่า process agent = Step5 restart ให้ (ท่อน AGENTRESTART)
# ============================================================================
function Invoke-GuardSelfHeal {
    Write-Log "========================================" "INFO"
    Write-Log "Guard self-heal: ensure task-guard wodle" "INFO"
    Write-Log "========================================" "INFO"

    $guardItems = @(
        @{
            RelPath      = "ssjmuk-task-guard.ps1"
            TargetPath   = "C:\install-sysmon\ssjmuk-task-guard.ps1"
            MinBytes     = 500
            EndMarker    = '# EOF-SENTINEL-SSJMUK'
            IsPowerShell = $true
        },
        @{
            RelPath      = "setup-task-scheduler.ps1"
            TargetPath   = "C:\install-sysmon\setup-task-scheduler.ps1"
            MinBytes     = 2000
            EndMarker    = '# EOF-SENTINEL-SSJMUK'
            IsPowerShell = $true
        }
    )
    $dlOk = Invoke-AtomicGroupUpdate -GroupName "guard" -Items $guardItems
    if (-not $dlOk) {
        Write-Log "guard.ps1 not in usable state - skip wodle insert" "ERROR"
        return $false
    }

    $OssecConf = "C:\Program Files (x86)\ossec-agent\ossec.conf"
    if (-not (Test-Path $OssecConf)) {
        Write-Log "ossec.conf not found: $OssecConf - agent missing? skip" "WARNING"
        return $false
    }

    $Tag = "ssjmuk-task-guard"
    $raw = Get-Content -Path $OssecConf -Raw
    if ($raw -match [regex]::Escape($Tag)) {
        Write-Log "wodle '$Tag' already in ossec.conf - no change" "SUCCESS"
        return $true
    }

    # single-quoted here-string: literal (ไม่ expand $ / backtick), terminator '@ ต้องชิดซ้าย
    $wodle = @'
  <wodle name="command">
    <disabled>no</disabled>
    <tag>ssjmuk-task-guard</tag>
    <command>PowerShell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\install-sysmon\ssjmuk-task-guard.ps1"</command>
    <interval>6h</interval>
    <run_on_start>yes</run_on_start>
    <ignore_output>no</ignore_output>
    <timeout>120</timeout>
  </wodle>
'@

    try {
        $bak = "$OssecConf" + "_bck13aug2569"
        if (-not (Test-Path $bak)) { Copy-Item $OssecConf $bak -Force }
        $idx = $raw.LastIndexOf("</ossec_config>")
        if ($idx -lt 0) {
            Write-Log "</ossec_config> not found in ossec.conf - skip insert" "ERROR"
            return $false
        }
        $new = $raw.Substring(0, $idx) + "`r`n" + $wodle + "`r`n" + $raw.Substring($idx)
        # UTF-8 no BOM: BOM ต้นไฟล์ทำ Wazuh XML parser reject -> agent ไม่ start
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($OssecConf, $new, $utf8NoBom)
        Write-Log "Inserted wodle '$Tag' into ossec.conf (Step5 restart loads it)" "SUCCESS"
        return $true
    } catch {
        Write-Log "Failed to insert wodle: $($_.Exception.Message)" "ERROR"
        return $false
    }
}

# CA trust deploy: ดึง FortiGate deep-inspection CA + import เข้า Trusted Root
# ไม่ต้อง restart service (CA มีผลทันที ต่างจาก guard ที่รอ Step5)
# .cer = public cert (ไม่ลับ), Install-FortiGateCA.ps1 verify CA:TRUE + idempotent by thumbprint
function Invoke-CATrustDeploy {
    Write-Log "========================================" "INFO"
    Write-Log "CA trust: ensure FortiGate deep-inspection CA installed" "INFO"
    Write-Log "========================================" "INFO"

    $caItems = @(
        @{
            RelPath      = "Install-FortiGateCA.ps1"
            TargetPath   = "C:\install-sysmon\Install-FortiGateCA.ps1"
            MinBytes     = 1500
            EndMarker    = '# EOF-SENTINEL-SSJMUK'
            IsPowerShell = $true
        },
        @{
            RelPath      = "Fortinet_CA_SSL.cer"
            TargetPath   = "C:\install-sysmon\Fortinet_CA_SSL.cer"
            MinBytes     = 1000
            EndMarker    = '-----END CERTIFICATE-----'   # PEM end = truncation guard
            IsPowerShell = $false
        }
    )
    $dlOk = Invoke-AtomicGroupUpdate -GroupName "ca-trust" -Items $caItems
    if (-not $dlOk) {
        $script:CATrustInfo = "download failed"
        Write-Log "CA files not in usable state - skip import" "ERROR"
        return $false
    }

    $installer = "C:\install-sysmon\Install-FortiGateCA.ps1"
    $cert      = "C:\install-sysmon\Fortinet_CA_SSL.cer"
    try {
        $out = & PowerShell.exe -NoProfile -ExecutionPolicy Bypass -File $installer -CertPath $cert 2>&1
        $rc = $LASTEXITCODE
        $outText = ($out | Out-String)
        foreach ($line in $out) { if ("$line".Trim()) { Write-Log "  [CA] $line" "INFO" } }
        if ($rc -eq 0) {
            if ($outText -match 'already present')          { $script:CATrustInfo = 'already trusted' }
            elseif ($outText -match 'SUCCESS: CA installed') { $script:CATrustInfo = 'installed' }
            else                                             { $script:CATrustInfo = 'ensured' }
            Write-Log "CA trust ensured ($script:CATrustInfo)" "SUCCESS"
            return $true
        }
        $script:CATrustInfo = "failed (exit $rc)"
        Write-Log "CA installer exit $rc - CA not trusted (check .cer is a CA cert)" "WARNING"
        return $false
    } catch {
        $script:CATrustInfo = "error"
        Write-Log "CA install failed: $($_.Exception.Message)" "ERROR"
        return $false
    }
}

# AGENTRESTART-BEGIN
# ตัดสินว่า Step5 ต้อง restart ไหม แบบไม่เก็บ state : config ถูกเขียนหลัง process เริ่ม = agent ยังไม่ได้โหลด (รวม wodle
# ที่ guard แทรก / แก้นอกรอบ) ; agent.conf จาก manager ไม่ต้องดู (agent restart เองเมื่อ merged.mg เปลี่ยน)
# agent หลุด / keepalive เก่า = restart เพื่อกู้ (แทนหน้าที่เดิมของ restart รายวันที่ไม่มีบันทึกเหตุผล) ; อ่านค่าไม่ได้ = restart
# smoke: repo CSOC vnc-helpdesk\tests\test-step5-restart.ps1
function Get-AgentRestartReason {
    param(
        [string]$ServiceStatus,
        $ProcStart,
        [datetime[]]$ConfWrites,
        [string]$StateText,
        [datetime]$Now,
        [int]$StaleMinutes = 30
    )
    if ($ServiceStatus -ne 'Running') { return "service $ServiceStatus" }
    if (-not $ProcStart) { return 'agent process start unknown' }
    foreach ($w in @($ConfWrites)) { if ($w -gt $ProcStart) { return 'config changed' } }
    if (-not $StateText) { return 'state file unreadable' }
    $st = [regex]::Match($StateText, "(?m)^status='([^']*)'")
    if (-not $st.Success) { return 'agent status unknown' }
    if ($st.Groups[1].Value -ne 'connected') { return "agent $($st.Groups[1].Value)" }
    $ka = [regex]::Match($StateText, "(?m)^last_keepalive='([^']+)'")
    $t = [datetime]::MinValue
    $ok = $ka.Success -and [datetime]::TryParseExact($ka.Groups[1].Value, 'yyyy-MM-dd HH:mm:ss',
        [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$t)
    if (-not $ok) { return 'keepalive unknown' }
    $age = [int](($Now - $t).TotalMinutes)
    if ($age -gt $StaleMinutes) { return "keepalive stale $age min" }
    return ''
}

# 8b เดิม rotate ทุกวัน (ไฟล์ว่างที่ 8b สร้างเองตอน 10:xx = วันรุ่งขึ้นเก่ากว่าวันนี้เสมอ) -> stop WazuhSvc ทุกวัน = FIM ตั้งต้นใหม่
# AR log โตช้า (เครื่อง admin ใหญ่สุด 86 KB) -> rotate เฉพาะไฟล์ >= 1 MB
# log ที่ถูกเขียนทุกวันไม่มีวัน "เก่ากว่าวันนี้" -> โตไม่จำกัด จึงมีเพดาน MaxBytes ที่หมุนไม่ว่าเขียนล่าสุดวันไหน
# 5 MB ไม่ใช่ 1 MB: log ที่โต ~0.1 MB/วัน หมุนราว 50 วันครั้งแทนทุก ~10 วัน
function Test-ArLogRotateNeeded([long]$Length, [datetime]$LastWrite, [datetime]$Today, [long]$MinBytes = 1MB, [long]$MaxBytes = 5MB) {
    if ($Length -ge $MaxBytes) { return $true }
    return ($Length -gt 0) -and ($Length -ge $MinBytes) -and ($LastWrite.Date -lt $Today.Date)
}

# เปลี่ยนชื่อแล้วสร้างใหม่ ไม่ใช่ copy + clear: บรรทัดที่เขียนระหว่าง copy กับ clear หายถาวร
# รอให้ไฟล์นิ่งก่อน: agent ที่เปิดไฟล์อยู่จะทิ้งส่วนที่ยังไม่อ่านเมื่อเห็นว่าไฟล์ถูกแทน (อ่านทุก ~2 วินาที)
# OpenOrCreate ไม่ใช่ Create: โปรแกรมอื่นอาจสร้างไฟล์และเขียนไปแล้วหลังเปลี่ยนชื่อ ห้ามล้างทับ
function Move-ArLog([string]$Path, [string]$Archive, [int]$IdleSec = 5, [int]$WaitSec = 30) {
    $deadline = [datetime]::UtcNow.AddSeconds($WaitSec)
    while (([datetime]::UtcNow - [IO.File]::GetLastWriteTimeUtc($Path)).TotalSeconds -lt $IdleSec -and [datetime]::UtcNow -lt $deadline) {
        Start-Sleep -Milliseconds 500
    }
    [IO.File]::Move($Path, $Archive)
    try {
        $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
        [IO.File]::Open($Path, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::Write, $share).Dispose()
    } catch { }
}

# เก็บตามอายุอย่างเดียวไม่จำกัดพื้นที่: วันที่ log ท่วมไฟล์ใหญ่จะค้าง 90 วัน -> จำกัดรวม 20 MB (ปกติ 90 วัน ~10 MB) ลบเก่าสุดก่อน
# ไฟล์ล่าสุดที่ยังไม่ครบ 7 วันเก็บไว้แม้เกินเพดาน: log ท่วมคือเหตุที่ต้องเปิดดู
function Get-ArArchiveOverCap([object[]]$Files, [datetime]$Now, [long]$MaxTotal = 20MB, [int]$KeepNewestDays = 7) {
    $sum = 0L; $first = $true
    foreach ($x in @($Files | Where-Object { $_ } | Sort-Object LastWriteTime -Descending)) {
        $keep = $first -and ($Now - $x.LastWriteTime).TotalDays -lt $KeepNewestDays
        $first = $false
        if ($keep -or $sum + $x.Length -le $MaxTotal) { $sum += $x.Length } else { $x }
    }
}
# AGENTRESTART-END

function Invoke-Step5-RestartService {
    Write-Log "========================================" "INFO"
    Write-Log "Step 5: Restart Wazuh Service" "INFO"
    Write-Log "========================================" "INFO"

    $ServiceName = "WazuhSvc"
    $Service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue

    if (-not $Service) {
        Write-Log "Service '$ServiceName' not found. Skipping." "WARNING"
        return $true
    }

    Write-Log "Current status: $($Service.Status)" "INFO"

    $MaxServiceRetries = 3
    $ServiceAttempt    = 0

    while ($ServiceAttempt -lt $MaxServiceRetries) {
        $ServiceAttempt++
        Write-Log "Restart attempt $ServiceAttempt/$MaxServiceRetries..." "INFO"

        try {
            # Stop ก่อนถ้ายังรันอยู่
            $CurrentService = Get-Service -Name $ServiceName -ErrorAction Stop
            if ($CurrentService.Status -ne 'Stopped') {
                Write-Log "Stopping service..." "INFO"
                Stop-Service -Name $ServiceName -Force -ErrorAction Stop

                # รอจนหยุดจริง (max 30 วินาที)
                $WaitCount = 0
                do {
                    Start-Sleep -Seconds 2
                    $WaitCount++
                    $CurrentService = Get-Service -Name $ServiceName -ErrorAction Stop
                    Write-Log "Waiting for stop... ($($CurrentService.Status))" "INFO"
                } while ($CurrentService.Status -ne 'Stopped' -and $WaitCount -lt 15)

                if ($CurrentService.Status -ne 'Stopped') {
                    Write-Log "Service did not stop after 30s. Retrying..." "WARNING"
                    continue
                }
            }

            # Start
            Write-Log "Starting service..." "INFO"
            Start-Service -Name $ServiceName -ErrorAction Stop

            # รอจนรันจริง (max 20 วินาที)
            $WaitCount = 0
            do {
                Start-Sleep -Seconds 2
                $WaitCount++
                $CurrentService = Get-Service -Name $ServiceName -ErrorAction Stop
            } while ($CurrentService.Status -ne 'Running' -and $WaitCount -lt 10)

            if ($CurrentService.Status -eq 'Running') {
                Write-Log "Service restarted successfully. Status: $($CurrentService.Status)" "SUCCESS"
                return $true
            } else {
                Write-Log "Service did not reach Running state. Status: $($CurrentService.Status)" "WARNING"
            }

        } catch {
            Write-Log "Attempt $ServiceAttempt failed: $($_.Exception.Message)" "WARNING"
        }

        if ($ServiceAttempt -lt $MaxServiceRetries) {
            Write-Log "Waiting 10s before next attempt..." "INFO"
            Start-Sleep -Seconds 10
        }
    }

    Write-Log "Failed to restart '$ServiceName' after $MaxServiceRetries attempts" "ERROR"
    return $false
}

# main เรียกตัวนี้ ; Step7 เรียก Invoke-Step5-RestartService ตรง (หลังอัปเกรดต้อง restart เสมอ)
function Invoke-Step5-RestartIfNeeded {
    $AgentDir = "${env:ProgramFiles(x86)}\ossec-agent"
    $Svc = Get-Service -Name "WazuhSvc" -ErrorAction SilentlyContinue
    $SvcStatus = if ($Svc) { [string]$Svc.Status } else { 'missing' }
    $ProcStart = $null
    try { $ProcStart = (Get-Process -Name "wazuh-agent" -ErrorAction Stop | Select-Object -First 1).StartTime } catch {}
    $Writes = @()
    foreach ($f in @("ossec.conf", "local_internal_options.conf")) {
        $p = Join-Path $AgentDir $f
        if (Test-Path $p) { $Writes += (Get-Item $p).LastWriteTime }
    }
    $StateText = $null
    try { $StateText = Get-Content -Path (Join-Path $AgentDir "wazuh-agent.state") -Raw -ErrorAction Stop } catch {}
    $Reason = Get-AgentRestartReason -ServiceStatus $SvcStatus -ProcStart $ProcStart -ConfWrites $Writes -StateText $StateText -Now (Get-Date)

    if ($Reason) {
        $script:Step5Info = "restart: $Reason"
    } elseif ($Step5Mode -ne "enforce") {
        $script:Step5Info = "would-skip (dry-run)"
    } else {
        $script:Step5Info = "skip: no change"
        Write-Log "Step 5: no config change, agent connected (started $ProcStart) - skip restart, keep FIM baseline" "SUCCESS"
        return $true
    }
    Write-Log "Step 5 decision: $script:Step5Info (mode=$Step5Mode)" "INFO"
    return Invoke-Step5-RestartService
}

function Invoke-Step6-BlockFoxitFirewall {
    Write-Log "========================================" "INFO"
    Write-Log "Step 6: Block All Foxit Software Outbound (Firewall)" "INFO"
    Write-Log "========================================" "INFO"

    # Resolve base paths - ครอบคลุมทุก product ใน Foxit Software folder
    $PF86    = ${env:ProgramFiles(x86)}
    $PF64    = ${env:ProgramFiles}
    $AppData = $env:APPDATA

    if (-not $PF86) {
        $PF86 = $env:ProgramFiles
        Write-Log "ProgramFiles(x86) not found, falling back to ProgramFiles: $PF86" "WARNING"
    }

    # Scan root "Foxit Software" ทั้งสอง location - recursive ครอบทุก product
    $ScanPaths = @(
        @{ Label = "ProgramFiles(x86)"; Path = Join-Path $PF86    "Foxit Software" },
        @{ Label = "ProgramFiles"; Path = Join-Path $PF64    "Foxit Software" },
        @{ Label = "AppData";      Path = Join-Path $AppData "Foxit Software" }
    )

    $AnyFailed   = $false
    $TotalBlocked = 0

    foreach ($Scan in $ScanPaths) {
        Write-Log "Scanning: [$($Scan.Label)] $($Scan.Path)" "INFO"

        if (-not (Test-Path $Scan.Path)) {
            Write-Log "  Path not found - Foxit may not be installed here, skipping: $($Scan.Path)" "WARNING"
            continue
        }

        # Enumerate .exe ทุกตัวแบบ recursive (ครอบ PhantomPDF, PDF Reader, PDF Editor ฯลฯ)
        $Exes = Get-ChildItem -Path $Scan.Path -Filter "*.exe" -Recurse -ErrorAction SilentlyContinue
        if (-not $Exes) {
            Write-Log "  No .exe files found under: $($Scan.Path)" "WARNING"
            continue
        }

        Write-Log "  Found $($Exes.Count) exe(s) - creating firewall rules..." "INFO"

        foreach ($Exe in $Exes) {
            # ชื่อ rule: "Block Foxit [label] [relative path]" เพื่อหลีกเลี่ยงชื่อซ้ำข้าม product
            $RelPath     = $Exe.FullName.Substring($Scan.Path.Length).TrimStart('\')
            $RuleName    = "Block Foxit [$($Scan.Label)] $RelPath Outbound"

            try {
                # ใช้ Where-Object นับจำนวนจริง -- Get-NetFirewallRule ไม่ throw เมื่อไม่เจอ rule
                # จึงตรวจด้วย Count แทนการ cast เป็น bool
                $ExistingRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue |
                    Where-Object { $_.DisplayName -eq $RuleName })

                if ($ExistingRules.Count -gt 0) {
                    Write-Log "  Rule already exists ($($ExistingRules.Count) copy) - skipping: $RelPath" "INFO"
                    continue
                }

                New-NetFirewallRule `
                    -DisplayName  $RuleName `
                    -Direction    Outbound `
                    -Action       Block `
                    -Program      $Exe.FullName `
                    -Profile      Any `
                    -Enabled      True `
                    -Description  "Blocked by SSJMUK automation script" `
                    -ErrorAction  Stop | Out-Null

                Write-Log "  Blocked: $RelPath" "SUCCESS"
                $TotalBlocked++

            } catch {
                Write-Log "  Failed to create rule for '$RelPath': $($_.Exception.Message)" "ERROR"
                $AnyFailed = $true
            }
        }

        Write-Log "  Done scanning [$($Scan.Label)]: $($Exes.Count) exe(s) processed" "INFO"
    }

    Write-Log "Total rules created: $TotalBlocked" "INFO"

    if ($AnyFailed) {
        Write-Log "Step 6 completed with some errors" "WARNING"
        return $false
    }

    Write-Log "Step 6 completed successfully" "SUCCESS"
    return $true
}

function Get-SystemDriveFreeMB {
    try { [math]::Floor((New-Object System.IO.DriveInfo($env:SystemDrive)).AvailableFreeSpace / 1MB) } catch { $null }
}

# สร้างโฟลเดอร์ (และชั้นบน) ; เจอ junction / symlink = มีคนวางไว้ให้ชี้ไปที่อื่น -> ไม่ใช้
function Initialize-InstallerDir([string]$Dir) {
    foreach ($d in @((Split-Path $Dir), $Dir)) {
        if (Test-Path -LiteralPath $d) {
            if ((Get-Item -LiteralPath $d -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "reparse point: $d" }
        } else { New-Item -ItemType Directory -Path $d -Force -ErrorAction Stop | Out-Null }
    }
    return $Dir
}

# โหลดตัวติดตั้งที่ pin SHA256 : คืนชื่อแหล่งที่ได้ไฟล์ถูกต้อง หรือ $null ; ไฟล์ผิด hash ไม่ถูกย้ายเข้า Destination
function Get-PinnedInstaller {
    param(
        [Parameter(Mandatory=$true)] [string]$RelPath,
        [Parameter(Mandatory=$true)] [string]$VendorUrl,
        [Parameter(Mandatory=$true)] [string]$Sha256,
        [Parameter(Mandatory=$true)] [string]$Destination
    )
    $sources = @()
    if ($FileServerBaseUrl -and $FileServerBaseUrl.Trim() -and $FileServerBaseUrl -notmatch '<host>') {
        $sources += @{ Name = "FileServer"; Url = "$FileServerBaseUrl/$RelPath"; TimeoutSec = 20; Retries = 2 }
    }
    $sources += @{ Name = "GitHub"; Url = "$GitHubBaseUrl/$RelPath"; TimeoutSec = 60; Retries = 2 }
    $sources += @{ Name = "Vendor"; Url = $VendorUrl; TimeoutSec = 60; Retries = 1 }

    $tmp = "$Destination.tmp"
    $ProgressPreference = 'SilentlyContinue'
    foreach ($src in $sources) {
        for ($attempt = 1; $attempt -le $src.Retries; $attempt++) {
            Write-Log "Fetch '$RelPath' <- $($src.Name) (attempt $attempt/$($src.Retries))" "INFO"
            try {
                Invoke-WebRequest -Uri $src.Url -OutFile $tmp -UseBasicParsing -TimeoutSec $src.TimeoutSec -ErrorAction Stop
                $hash = (Get-FileHash -LiteralPath $tmp -Algorithm SHA256 -ErrorAction Stop).Hash
                if ($hash -eq $Sha256) {
                    Move-Item -LiteralPath $tmp -Destination $Destination -Force -ErrorAction Stop
                    Write-Log "Fetched '$RelPath' <- $($src.Name), SHA256 matches" "SUCCESS"
                    $script:FetchSources[$src.Name] = 1 + [int]$script:FetchSources[$src.Name]
                    return $src.Name
                }
                Write-Log "SHA256 mismatch for '$RelPath' <- $($src.Name): $hash" "WARNING"
            } catch {
                Write-Log "Fetch '$RelPath' <- $($src.Name) failed: $($_.Exception.Message)" "WARNING"
            }
            if ($attempt -lt $src.Retries) { Start-Sleep -Seconds 5 }
        }
    }
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    return $null
}

# คืน exit code ของ msiexec ; -1 = เกินเวลา ; 1618 (มีตัวติดตั้งอื่นทำงานอยู่ เช่น Windows Update) รอแล้วลองอีกครั้ง
function Invoke-MsiInstall([string]$MsiPath, [string]$LogPath, [int]$TimeoutSec = 600, [int]$BusyWaitSec = 120) {
    foreach ($try in 1, 2) {
        $p = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -PassThru -ErrorAction Stop `
                           -ArgumentList "/i `"$MsiPath`" /q /norestart /l*v `"$LogPath`""
        $null = $p.Handle   # ไม่จับ handle ไว้ ExitCode จะว่างใน PowerShell 5.1
        if (-not $p.WaitForExit($TimeoutSec * 1000)) { return -1 }
        if ($p.ExitCode -ne 1618 -or $try -eq 2) { return [int]$p.ExitCode }
        Write-Log "Another installation is in progress (1618), waiting $BusyWaitSec s" "WARNING"
        Start-Sleep -Seconds $BusyWaitSec
    }
}

function Test-ServiceStartedAfter([string]$Name, [datetime]$Since) {
    try {
        $svc = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
        if (-not $svc -or $svc.State -ne 'Running' -or -not $svc.ProcessId) { return $false }
        return (Get-Process -Id $svc.ProcessId -ErrorAction Stop).StartTime -gt $Since
    } catch { return $false }
}

function Invoke-Step7-UpgradeWazuhAgent {
    param(
        [Parameter(Mandatory=$true)] [string]$TargetVersion,
        [Parameter(Mandatory=$true)] [string]$DownloadUrl,
        [Parameter(Mandatory=$true)] [string]$Sha256
    )

    Write-Log "========================================" "INFO"
    Write-Log "Step 7: Upgrade Wazuh Agent" "INFO"
    Write-Log "Target Version : $TargetVersion" "INFO"
    Write-Log "Download URL   : $DownloadUrl" "INFO"
    Write-Log "========================================" "INFO"

    # ── 1. ตรวจ version ปัจจุบันจาก wazuh-agent.exe PE header ──────────────────
    $AgentDir  = "${env:ProgramFiles(x86)}\ossec-agent"
    $AgentExe  = Join-Path $AgentDir "wazuh-agent.exe"

    if (-not (Test-Path $AgentExe)) {
        Write-Log "Wazuh Agent not found at '$AgentExe'. Skipping upgrade." "WARNING"
        return $false
    }

    try {
        $CurrentVersion = (Get-Item $AgentExe -ErrorAction Stop).VersionInfo.ProductVersion -replace '^v',''
        if (-not $CurrentVersion) {
            Write-Log "ProductVersion is empty in wazuh-agent.exe. Cannot determine current version." "ERROR"
            return $false
        }
        Write-Log "Current version : $CurrentVersion (from wazuh-agent.exe ProductVersion)" "INFO"
        Write-Log "Target  version : $TargetVersion" "INFO"
    } catch {
        Write-Log "Failed to read version from wazuh-agent.exe: $($_.Exception.Message)" "ERROR"
        return $false
    }

    # เปรียบเทียบด้วย [System.Version] เพื่อรองรับ semantic versioning
    try {
        $CurrentVer = [System.Version]$CurrentVersion
        $TargetVer  = [System.Version]$TargetVersion
    } catch {
        Write-Log "Version parse error - current='$CurrentVersion' target='$TargetVersion': $($_.Exception.Message)" "ERROR"
        return $false
    }

    if ($CurrentVer -ge $TargetVer) {
        Write-Log "Already at version $CurrentVersion (>= $TargetVersion). No upgrade needed." "SUCCESS"
        $script:WazuhVersionInfo = "v$CurrentVersion (up-to-date)"
        return $true
    }

    Write-Log "Upgrade required: $CurrentVersion -> $TargetVersion" "INFO"

    # ── 2. พื้นที่ว่าง: MSI ถอนของเก่าก่อนลงของใหม่ ดิสก์เต็มกลางทาง = เครื่องไม่มี agent ─────
    $script:WazuhVersionInfo = "v$CurrentVersion, target v$TargetVersion"
    $FreeMB = Get-SystemDriveFreeMB
    if ($null -ne $FreeMB -and $FreeMB -lt 500) {
        Write-Log "Only $FreeMB MB free on system drive. Skipping upgrade." "ERROR"
        $script:WazuhVersionInfo += " FAIL: disk $FreeMB MB free"
        return $false
    }

    # ── 3. Download MSI (file server -> GitHub -> ผู้ผลิต) ─────────────────────
    # โฟลเดอร์ใต้ Program Files: TEMP ผู้ใช้ทั่วไปเขียนได้ สลับไฟล์หลังตรวจ hash ได้
    $MsiFileName = Split-Path $DownloadUrl -Leaf
    $MsiPath     = $null
    try {
        $MsiDir  = Initialize-InstallerDir (Join-Path $env:ProgramFiles "SSJMUK\installers")
        $MsiPath = Join-Path $MsiDir $MsiFileName
        $Source  = Get-PinnedInstaller -RelPath "wazuh/msi/$MsiFileName" -VendorUrl $DownloadUrl -Sha256 $Sha256 -Destination $MsiPath
    } catch {
        Write-Log "Installer download error: $($_.Exception.Message)" "ERROR"
        $Source = $null
    }
    if (-not $Source) {
        $script:WazuhVersionInfo += " FAIL: download"
        return $false
    }

    # ── 4. Run installer ───────────────────────────────────────────────────────
    $InstallStart = Get-Date
    $MsiLog = "$MsiPath.log"
    try { $Code = Invoke-MsiInstall -MsiPath $MsiPath -LogPath $MsiLog }
    catch {
        # ห้ามหลุดออกไป: main ไม่มี catch รายขั้น -> Step 8-11 จะไม่ถูกรัน
        Write-Log "Failed to run installer: $($_.Exception.Message)" "ERROR"
        $Code = -2
    }
    Write-Log "Installer exited with code: $Code" "INFO"
    if ($Code -eq -1) {
        # ไม่ kill: ตัวติดตั้งจริงอยู่ใน service ของ Windows Installer ตัดกลางทางเสี่ยง agent พัง ; ไฟล์คงไว้เพราะยังถูกใช้
        Write-Log "Installer still running after the time limit" "ERROR"
        $script:WazuhVersionInfo += " FAIL: msi timeout"
        return $false
    }
    Remove-Item -LiteralPath $MsiPath -Force -ErrorAction SilentlyContinue
    if ($Code -ne 0 -and $Code -ne 3010) {
        # log ของ msiexec เก็บไฟล์เดียวต่อรุ่น เขียนทับทุกครั้ง
        Write-Log "Installer failed ($Code), see $MsiLog" "ERROR"
        $script:WazuhVersionInfo += " FAIL: msi $Code"
        return $false
    }
    Remove-Item -LiteralPath $MsiLog -Force -ErrorAction SilentlyContinue
    if ($Code -eq 3010) { Write-Log "Installer requests reboot - please restart the machine when convenient." "WARNING" }

    # ── 5. Verify version หลัง upgrade ────────────────────────────────────────
    Start-Sleep -Seconds 5   # รอ installer replace wazuh-agent.exe เสร็จ
    $NewVersion = $null
    try {
        $NewVersion = (Get-Item $AgentExe -ErrorAction Stop).VersionInfo.ProductVersion -replace '^v',''
        Write-Log "Installed version: $NewVersion (from wazuh-agent.exe ProductVersion)" "INFO"
        $Verified = [System.Version]$NewVersion -ge $TargetVer
    } catch {
        Write-Log "Could not verify version after install: $($_.Exception.Message)" "WARNING"
        $Verified = $false
    }

    # ── 6. Service: MSI start ให้แล้วไม่ต้อง restart ซ้ำ (restart = สแกน SCA/FIM ใหม่ คิว agent เต็ม) ──
    $RestartOk = $true
    if (Test-ServiceStartedAfter -Name "WazuhSvc" -Since $InstallStart) {
        Write-Log "WazuhSvc already running on the new version" "SUCCESS"
    } else {
        $RestartOk = Invoke-Step5-RestartService
    }

    if (-not $Verified) {
        Write-Log "Version after install ($NewVersion) is not $TargetVersion" "ERROR"
        $script:WazuhVersionInfo = "v$CurrentVersion -> v$NewVersion FAIL: verify"
        return $false
    }
    $script:WazuhVersionInfo = "v$CurrentVersion -> v$NewVersion via $Source"
    if (-not $RestartOk) {
        Write-Log "Service not running after upgrade - manual check required." "ERROR"
        $script:WazuhVersionInfo += " FAIL: service not running"
        return $false
    }
    Write-Log "Step 7 completed successfully" "SUCCESS"
    return $true
}

function Invoke-Step8-RotateLogs {
    Write-Log "========================================" "INFO"
    Write-Log "Step 8: Log Rotation (90-day retention)" "INFO"
    Write-Log "========================================" "INFO"

    $RetentionDays = 90
    $CutoffDate    = (Get-Date).AddDays(-$RetentionDays)
    $AnyFailed     = $false

    # ── 8a. Sysmon install logs: C:\install-sysmon\logs ──────────────────────────
    $SysmonLogDir = $LogDir
    Write-Log "8a: Rotating Sysmon logs at: $SysmonLogDir" "INFO"

    if (Test-Path $SysmonLogDir) {
        try {
            $OldFiles = Get-ChildItem -Path $SysmonLogDir -File -Recurse -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -lt $CutoffDate }

            if ($OldFiles -and $OldFiles.Count -gt 0) {
                $DeleteCount = 0
                foreach ($File in $OldFiles) {
                    try {
                        Remove-Item -Path $File.FullName -Force -ErrorAction Stop
                        $DeleteCount++
                    } catch {
                        Write-Log "  Failed to delete '$($File.FullName)': $($_.Exception.Message)" "WARNING"
                        $AnyFailed = $true
                    }
                }
                Write-Log "8a: Deleted $DeleteCount file(s) older than $RetentionDays days from $SysmonLogDir" "SUCCESS"
            } else {
                Write-Log "8a: No files older than $RetentionDays days found in $SysmonLogDir" "INFO"
            }
        } catch {
            Write-Log "8a: Error scanning $SysmonLogDir - $($_.Exception.Message)" "WARNING"
            $AnyFailed = $true
        }
    } else {
        Write-Log "8a: Sysmon log directory not found, skipping: $SysmonLogDir" "WARNING"
    }

    # ── 8b. Wazuh active-responses.log rotation ───────────────────────────────────
    # Strategy:
    #   1. If active-responses.log is >= 1 MB and NOT from today, or >= 5 MB, rename it to active-responses.log.YYYYMMDD
    #   2. Delete archived files older than 90 days, then the oldest ones while the archives total more than 20 MB
    #   3. A smaller log from today is left alone
    $ArDir      = "${env:ProgramFiles(x86)}\ossec-agent\active-response"
    $LiveLog    = Join-Path $ArDir "active-responses.log"
    $TodayStamp = Get-Date -Format "yyyyMMdd"

    Write-Log "8b: Rotating active-responses.log at: $ArDir" "INFO"

    if (Test-Path $ArDir) {

        # Rotate the live log when Test-ArLogRotateNeeded says so
        if (Test-Path $LiveLog) {
            $LiveItem = Get-Item $LiveLog

            if (Test-ArLogRotateNeeded -Length $LiveItem.Length -LastWrite $LiveItem.LastWriteTime -Today (Get-Date)) {
                $ArchiveName = "active-responses.log.$((Get-Item $LiveLog).LastWriteTime.ToString('yyyyMMdd'))"
                $ArchivePath = Join-Path $ArDir $ArchiveName

                if (Test-Path $ArchivePath) {
                    $ArchiveName = "$ArchiveName-$(Get-Date -Format 'HHmmss')"
                    $ArchivePath = Join-Path $ArDir $ArchiveName
                }

                # Try without touching the agent first: a service stop skips lines not read yet and restarts the FIM baseline
                $WazuhStopped = $false
                try {
                    try {
                        Move-ArLog $LiveLog $ArchivePath
                    } catch {
                        Write-Log "8b: Log is locked ($($_.Exception.Message)) - stopping WazuhSvc to rotate" "INFO"
                        $WazuhSvc8b = Get-Service -Name "WazuhSvc" -ErrorAction SilentlyContinue
                        if ($WazuhSvc8b -and $WazuhSvc8b.Status -eq 'Running') {
                            $WazuhStopped = $true
                            Stop-Service -Name "WazuhSvc" -Force -ErrorAction Stop
                            Start-Sleep -Seconds 3
                        }
                        Move-ArLog $LiveLog $ArchivePath
                    }
                    Write-Log "8b: Rotated active-responses.log -> $ArchiveName (WazuhSvc stopped: $WazuhStopped)" "SUCCESS"
                } catch {
                    Write-Log "8b: Failed to rotate active-responses.log: $($_.Exception.Message)" "WARNING"
                    $AnyFailed = $true
                } finally {
                    if ($WazuhStopped) {
                        try {
                            Start-Service -Name "WazuhSvc" -ErrorAction Stop
                            Write-Log "8b: WazuhSvc restarted after rotation" "INFO"
                        } catch {
                            Write-Log "8b: Failed to restart WazuhSvc after rotation: $($_.Exception.Message)" "ERROR"
                            $AnyFailed = $true
                        }
                    }
                }
            } else {
                Write-Log "8b: active-responses.log $($LiveItem.Length) bytes (< 1 MB, or from today and < 5 MB) - no rotation, WazuhSvc not stopped" "INFO"
            }
        } else {
            Write-Log "8b: active-responses.log not found at $LiveLog" "INFO"
        }

        # Delete archived files older than 90 days or over the total size cap (pattern: active-responses.log.YYYYMMDD[-HHMMSS])
        try {
            $AllArchives = @(Get-ChildItem -Path $ArDir -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match '^active-responses\.log\.\d{8}(-\d{6})?$' })
            $OldArchives = @($AllArchives | Where-Object { $_.LastWriteTime -lt $CutoffDate })
            $OverCap = @(Get-ArArchiveOverCap @($AllArchives | Where-Object { $_.LastWriteTime -ge $CutoffDate }) (Get-Date))
            if ($OverCap.Count -gt 0) {
                Write-Log "8b: Archives exceed the size cap - deleting $($OverCap.Count) not yet $RetentionDays days old: $(($OverCap | ForEach-Object { "$($_.Name)=$([math]::Round($_.Length / 1MB, 1))MB" }) -join ' ')" "WARNING"
                $OldArchives += $OverCap
            }

            if ($OldArchives -and $OldArchives.Count -gt 0) {
                $DeleteCount = 0
                foreach ($Archive in $OldArchives) {
                    try {
                        Remove-Item -Path $Archive.FullName -Force -ErrorAction Stop
                        $DeleteCount++
                    } catch {
                        Write-Log "  Failed to delete archive '$($Archive.Name)': $($_.Exception.Message)" "WARNING"
                        $AnyFailed = $true
                    }
                }
                Write-Log "8b: Deleted $DeleteCount archive file(s) (older than $RetentionDays days or over the size cap)" "SUCCESS"
            } else {
                Write-Log "8b: No archives older than $RetentionDays days found" "INFO"
            }
        } catch {
            Write-Log "8b: Error scanning archives in $ArDir - $($_.Exception.Message)" "WARNING"
            $AnyFailed = $true
        }

    } else {
        Write-Log "8b: ossec-agent active-response directory not found, skipping: $ArDir" "WARNING"
    }

    if ($AnyFailed) {
        Write-Log "Step 8 completed with some warnings" "WARNING"
        return $false
    }

    Write-Log "Step 8 completed successfully" "SUCCESS"
    return $true
}

function Invoke-Step9-DeployVnc {
    Write-Log "========================================" "INFO"
    Write-Log "Step 9: VNC helpdesk (TightVNC)" "INFO"
    Write-Log "========================================" "INFO"

    if (-not (Test-Path $VncConfigPath)) {
        Write-Log "No VNC config in Wazuh shared - skip" "INFO"
        $script:VncInfo = "skip: no config"
        return $true
    }

    $deployPath = Join-Path $ScriptPath "deploy-vnc.ps1"
    $msiPath    = Join-Path $ScriptPath ($VncMsiRelPath -replace '/', '\')
    $scriptItem = @{
        RelPath = "deploy-vnc.ps1"; TargetPath = $deployPath
        MinBytes = 2000; EndMarker = '# EOF-SENTINEL-SSJMUK'; IsPowerShell = $true
    }
    if (-not (Invoke-AtomicGroupUpdate -GroupName "vnc-script" -Items @($scriptItem))) {
        $script:VncInfo = "download failed"
        return $false
    }

    # Targets (IP / wildcard / ชื่อเครื่อง) ตัดสินใน deploy-vnc.ps1 ที่เดียว ; เครื่องที่ไม่อยู่ใน wave ไม่ต้องโหลด MSI
    $plan = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $deployPath -Msi $msiPath -PlanOnly 2>&1
    $planCode = $LASTEXITCODE
    $planLine = $plan | Where-Object { "$_" -match '^(PLAN|SKIP|FAIL )' } | Select-Object -Last 1
    if ($planCode -ne 0) {
        $script:VncInfo = if ($planLine) { "$planLine" } else { "plan exit $planCode" }
        Write-Log "Step 9 plan failed: $script:VncInfo" "ERROR"
        return $false
    }
    if ("$planLine" -match '^SKIP') {
        Write-Log "VNC: $planLine" "INFO"
        $script:VncInfo = "skip: not target"
        return $true
    }

    # MSI ~2.5 MB โหลดเฉพาะเครื่องที่ยังไม่มี service (deploy-vnc.ps1 ตรวจ SHA256 + ลายเซ็นก่อนติดตั้ง)
    if (-not (Get-Service tvnserver -ErrorAction SilentlyContinue)) {
        New-Item -ItemType Directory -Path (Split-Path $msiPath) -Force | Out-Null
        $msiItem = @{
            RelPath = $VncMsiRelPath; TargetPath = $msiPath
            MinBytes = 1000000; EndMarker = $null; IsPowerShell = $false
        }
        if (-not (Invoke-AtomicGroupUpdate -GroupName "vnc-msi" -Items @($msiItem))) {
            $script:VncInfo = "MSI download failed"
            return $false
        }
    }

    $out  = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $deployPath -Msi $msiPath 2>&1
    $code = $LASTEXITCODE
    foreach ($l in $out) { Write-Log "  vnc: $l" "INFO" }
    $last = $out | Where-Object { "$_" -match '^(SUMMARY|SKIP|FAIL )' } | Select-Object -Last 1
    $script:VncInfo = if ($last) { "$last" } else { "exit $code" }
    if ($code -eq 0) {
        Write-Log "Step 9 completed: $script:VncInfo" "SUCCESS"
        return $true
    }
    Write-Log "Step 9 exit $code : $script:VncInfo" "ERROR"
    return $false
}

function Invoke-Step10-SpoolerWatchdog {
    Write-Log "========================================" "INFO"
    Write-Log "Step 10: Print Spooler watchdog ($SpoolerWatchdogMode)" "INFO"
    Write-Log "========================================" "INFO"

    # task ตรวจทุก 30 นาทีเรียกไฟล์นี้จาก path เดียวกัน -> อัปเดตแบบ atomic เหมือน Step 9
    $wdPath = Join-Path $ScriptPath "spooler-watchdog.ps1"
    $scriptItem = @{
        RelPath = "spooler-watchdog.ps1"; TargetPath = $wdPath
        MinBytes = 2000; EndMarker = '# EOF-SENTINEL-SSJMUK'; IsPowerShell = $true
    }
    if (-not (Invoke-AtomicGroupUpdate -GroupName "spooler-watchdog" -Items @($scriptItem))) {
        $script:SpoolerInfo = "download failed"
        return $false
    }

    $modeArg = if ($SpoolerWatchdogMode -eq "uninstall") { "-Uninstall" } else { "-Install" }
    $out  = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $wdPath $modeArg 2>&1
    $code = $LASTEXITCODE
    foreach ($l in $out) { Write-Log "  spooler: $l" "INFO" }
    $last = $out | Where-Object { "$_" -match '^(SUMMARY|FAIL )' } | Select-Object -Last 1
    $script:SpoolerInfo = if ($last) { "$last" } else { "exit $code" }
    if ($code -eq 0) {
        Write-Log "Step 10 completed: $script:SpoolerInfo" "SUCCESS"
        return $true
    }
    Write-Log "Step 10 exit $code : $script:SpoolerInfo" "ERROR"
    return $false
}

function Invoke-Step11-ClientHygiene {
    Write-Log "========================================" "INFO"
    Write-Log "Step 11: client hygiene ($ClientHygieneMode)" "INFO"
    Write-Log "========================================" "INFO"

    if ($ClientHygieneMode -ne "on") {
        $script:HygieneInfo = "skip: mode $ClientHygieneMode"
        return $true
    }
    $chPath = Join-Path $ScriptPath "client-hygiene.ps1"
    $scriptItem = @{
        RelPath = "client-hygiene.ps1"; TargetPath = $chPath
        MinBytes = 2000; EndMarker = '# EOF-SENTINEL-SSJMUK'; IsPowerShell = $true
    }
    if (-not (Invoke-AtomicGroupUpdate -GroupName "client-hygiene" -Items @($scriptItem))) {
        $script:HygieneInfo = "download failed"
        return $false
    }

    # client-hygiene โหลดไฟล์เสริม (pup/) เองเฉพาะเครื่องเป้าหมาย จาก source เดียวกับ step อื่น + ตรวจ SHA256
    $hyArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $chPath, '-GitHubBase', $GitHubBaseUrl)
    if ($FileServerBaseUrl) { $hyArgs += @('-FileServerBase', $FileServerBaseUrl) }
    $out  = & powershell.exe @hyArgs 2>&1
    $code = $LASTEXITCODE
    foreach ($l in $out) { Write-Log "  hygiene: $l" "INFO" }
    $last = $out | Where-Object { "$_" -match '^(SUMMARY|FAIL )' } | Select-Object -Last 1
    $script:HygieneInfo = if ($last) { "$last" } else { "exit $code" }
    if ($code -eq 0) {
        Write-Log "Step 11 completed: $script:HygieneInfo" "SUCCESS"
        return $true
    }
    Write-Log "Step 11 exit $code : $script:HygieneInfo" "ERROR"
    return $false
}

# FOLDERACL-BEGIN
# launcher ล็อกโฟลเดอร์ (ท่อน ACL-BEGIN ใน run-ssjmuk-task.bat) แต่ส่ง icacls ไป >nul -> การ์ดเป็นที่เดียวที่เห็นผลรายเครื่อง
# alert Sysmon ของ icacls หายเมื่อคิว agent เต็ม (รอบ 1 ธ.ค. 2569 เห็น 24/48) ; การ์ดส่งตรงทาง webhook ไม่ผ่านคิว Wazuh
# ตรวจตามความหมาย (ใครเขียนได้) ไม่เทียบ SDDL ตรงตัว : ลำดับ ACE / group ต่างกันได้ทุกเครื่อง
# smoke: repo CSOC vnc-helpdesk\tests\test-task-folderacl.ps1 (ดึงท่อน FOLDERACL-BEGIN..END ไปทดสอบกับ SDDL ในหน่วยความจำ)
$FolderAclAdminSids = @('S-1-5-18', 'S-1-5-32-544')
# WriteData AppendData WriteEA DeleteChild WriteAttributes Delete WRITE_DAC WRITE_OWNER GENERIC_ALL GENERIC_WRITE
$FolderAclWriteMask = [int64](0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000)

function Get-FolderAclSidLabel([string]$Sid) {
    switch ($Sid) {
        'S-1-5-11'     { return 'AU' }
        'S-1-5-32-545' { return 'BU' }
        'S-1-1-0'      { return 'WD' }
        'S-1-3-0'      { return 'CO' }
        'S-1-5-4'      { return 'IU' }
    }
    # SID รายบุคคลไม่ขึ้นการ์ด
    if ($Sid -like 'S-1-5-21-*') { return 'S-1-5-21-*' }
    return $Sid
}

function Test-FolderAclSd($Sd, [bool]$IsRoot) {
    $issues = @()
    $owner = $Sd.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    # เจ้าของแก้ DACL ได้เสมอ -> ต้องเป็น SYSTEM / Administrators
    if ($owner -notin $FolderAclAdminSids) { $issues += "owner $(Get-FolderAclSidLabel $owner)" }
    if ($IsRoot -and -not $Sd.AreAccessRulesProtected) { $issues += 'inherits parent' }
    foreach ($r in $Sd.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ("$($r.AccessControlType)" -ne 'Allow') { continue }
        if ($r.IdentityReference.Value -in $FolderAclAdminSids) { continue }
        if (([int64]$r.FileSystemRights -band $FolderAclWriteMask) -ne 0) {
            $issues += "$(Get-FolderAclSidLabel $r.IdentityReference.Value) write"
        }
    }
    @($issues | Select-Object -Unique)
}

function Get-FolderAclStatus([string]$Path, [int]$MaxItems = 3000) {
    if (Test-Path -LiteralPath (Join-Path $Path '.git')) { return @{ Ok = $true; Info = 'skip: .git working copy' } }
    try {
        $rootIssues = @(Test-FolderAclSd (Get-Acl -LiteralPath $Path) $true)
        $bad = 0; $first = ''; $n = 0
        $base = $Path.TrimEnd('\').Length + 1
        $queue = New-Object 'System.Collections.Generic.Queue[string]'
        $queue.Enqueue($Path)
        while ($queue.Count -gt 0 -and $n -lt $MaxItems) {
            foreach ($i in @(Get-ChildItem -LiteralPath $queue.Dequeue() -Force -ErrorAction SilentlyContinue)) {
                $n++
                $iss = @(Test-FolderAclSd (Get-Acl -LiteralPath $i.FullName) $false)
                if ($iss.Count) {
                    $bad++
                    if (-not $first) { $first = "$($i.FullName.Substring($base)): $($iss -join ', ')" }
                }
                # ไม่ตาม junction / symlink (วนซ้ำ หรือออกนอกโฟลเดอร์)
                if ($i.PSIsContainer -and (([int]$i.Attributes -band 0x400) -eq 0)) { $queue.Enqueue($i.FullName) }
                if ($n -ge $MaxItems) { break }
            }
        }
        $cap = if ($n -ge $MaxItems) { '+' } else { '' }
        if (-not $rootIssues.Count -and -not $bad) { return @{ Ok = $true; Info = "ok items=$n$cap" } }
        $parts = @()
        if ($rootIssues.Count) { $parts += "folder: $($rootIssues -join ', ')" }
        if ($bad) { $parts += "$bad item(s) e.g. $first" }
        $info = "FAIL $($parts -join ' ; ')"
        if ($info.Length -gt 180) { $info = $info.Substring(0, 180) + '...' }
        return @{ Ok = $false; Info = $info }
    } catch {
        return @{ Ok = $false; Info = "FAIL check error: $($_.Exception.Message)" }
    }
}

# ซ่อม (user อนุมัติ 3 ธ.ค. 2569): เครื่องที่ FAIL ตั้ง DACL ตรงตัวชุดเดียวกับ launcher (ท่อน ACL-BEGIN) แล้วตรวจซ้ำ
# เขียนเฉพาะส่วน DACL (sections Access) ไม่ต้องใช้สิทธิ์เปลี่ยน owner ; owner + ลูกใช้ icacls แบบ launcher
$FolderAclLockSddl = 'D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'

function Repair-FolderAcl([string]$Path) {
    $p = $Path.TrimEnd('\')
    # guard เดียวกับ launcher: เฉพาะโฟลเดอร์ชื่อ install-sysmon ที่ไม่ใช่ root ของไดรฟ์ และไม่ใช่ working copy (.git)
    if ((Split-Path -Leaf $p) -ne 'install-sysmon' -or $p.Length -le 3) { return $false }
    if (Test-Path -LiteralPath (Join-Path $p '.git')) { return $false }
    $icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
    # stderr ของ icacls (/C ข้ามไฟล์ที่ล็อก) ต้องไม่กลายเป็น exception เมื่อผู้เรียกตั้ง Stop
    $ErrorActionPreference = 'Continue'
    try {
        $sd = Get-Acl -LiteralPath $p -ErrorAction Stop
        $sd.SetSecurityDescriptorSddlForm($FolderAclLockSddl, [System.Security.AccessControl.AccessControlSections]::Access)
        (Get-Item -LiteralPath $p -Force).SetAccessControl($sd)
    } catch {
        Write-Log "FolderACL repair: set DACL failed: $($_.Exception.Message)" "ERROR"
        return $false
    }
    & $icacls "$p\*" /reset /T /C /Q 2>$null | Out-Null
    & $icacls $p /setowner '*S-1-5-32-544' /T /C /Q 2>$null | Out-Null
    return $true
}

# sha ย่อของ launcher ในการ์ด = นับเครื่องที่ยังใช้ launcher เก่าได้ทั้งฟลีต
function Get-LauncherSha([string]$Bat) {
    if (-not (Test-Path -LiteralPath $Bat)) { return 'none' }
    try { return (Get-FileHash -LiteralPath $Bat -Algorithm SHA256).Hash.Substring(0, 8).ToLower() } catch { return 'err' }
}

# cmd ที่กำลังอ่าน launcher (ps1 อาจเป็นหลานของ cmd : launcher เก่าเรียกผ่าน download-ssjmuk-task.ps1)
function Find-LauncherCmd {
    $p = $PID
    for ($i = 0; $i -lt 4; $i++) {
        $me = Get-CimInstance Win32_Process -Filter "ProcessId=$p" -ErrorAction SilentlyContinue
        if (-not $me) { return $null }
        $par = Get-CimInstance Win32_Process -Filter "ProcessId=$($me.ParentProcessId)" -ErrorAction SilentlyContinue
        # PID ถูกใช้ซ้ำได้: แม่ต้องเกิดก่อนลูก
        if (-not $par -or $par.CreationDate -gt $me.CreationDate) { return $null }
        if ($par.Name -ieq 'cmd.exe' -and "$($par.CommandLine)" -match '(?i)([a-z]:\\[^"]*\\run-ssjmuk-task\.bat)') {
            return @{ Pid = [int]$par.ProcessId; Bat = $Matches[1] }
        }
        $p = $par.ProcessId
    }
    return $null
}

# cmd อ่าน bat ตาม offset ขณะรัน -> ทับไฟล์ตอน cmd แม่ยังอยู่ = รันบรรทัดเพี้ยน ; updater รอ cmd แม่ (PID + ชื่อ) ปิดก่อน copy
# รอสูงสุด ~15 นาที ; หมดเวลา = ไม่ copy (ไฟล์ .new ค้าง รอบหน้าทำใหม่) ; ห้ามใช้ powershell ลูก -> cmd ล้วน
function New-LauncherSwapBat([int]$ParentPid, [string]$New, [string]$Bat) {
    $sys = '%SystemRoot%\System32'
    @(
        '@echo off',
        ('if not exist "{0}\tasklist.exe" exit /b 1' -f $sys),
        'set "GONE="',
        'for /L %%i in (1,1,180) do if not defined GONE (',
        ('    "{0}\tasklist.exe" /fi "PID eq {1}" /fi "IMAGENAME eq cmd.exe" /nh | "{0}\find.exe" " {1} " >nul || set "GONE=1"' -f $sys, $ParentPid),
        ('    if not defined GONE "{0}\PING.EXE" -n 6 127.0.0.1 >nul' -f $sys),
        ')',
        ('if defined GONE (copy /y "{0}" "{1}" >nul && del "{0}" >nul 2>&1)' -f $New, $Bat),
        'del "%~f0" >nul 2>&1'
    ) -join "`r`n"
}

# launcher รุ่นก่อนท่อน ACL (016 / 023 รุ่นก่อน 19 พ.ค. 2569) self-update ไม่สำเร็จ -> ps1 เปลี่ยนให้
# เรียกหลังตรวจ ACL ผ่านเท่านั้น (ไฟล์ .new + updater ต้องอยู่ในโฟลเดอร์ที่ล็อกแล้ว)
function Invoke-LauncherSwap([string]$Dir) {
    $bat = Join-Path $Dir 'run-ssjmuk-task.bat'
    if (-not (Test-Path -LiteralPath $bat)) { return '' }
    if ([IO.File]::ReadAllText($bat) -match 'REM ACL-BEGIN') { return '' }
    $c = Find-LauncherCmd
    if (-not $c) { return 'old:no-parent-cmd' }
    if ($c.Bat -ine $bat) { return 'old:other-path' }
    $new = Join-Path $Dir 'run-ssjmuk-task.new.bat'
    $tmp = Get-StagedDownload -RelPath 'run-ssjmuk-task.bat' -TargetPath $new -MinBytes 1000 -GitHubRetries 2
    if (-not $tmp) { return 'old:fetch-fail' }
    $txt = [IO.File]::ReadAllText($tmp)
    if ($txt -notmatch 'REM ACL-BEGIN' -or $txt -notmatch 'REM ACL-END') {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        return 'old:bad-fetch'
    }
    Move-Item -LiteralPath $tmp -Destination $new -Force
    $upd = Join-Path $Dir 'ssjmuk-launcher-swap.bat'
    [IO.File]::WriteAllText($upd, (New-LauncherSwapBat -ParentPid $c.Pid -New $new -Bat $bat), [Text.Encoding]::ASCII)
    Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\cmd.exe') -ArgumentList '/c', ('"' + $upd + '"') -WindowStyle Hidden
    Write-Log "Launcher swap staged: parent cmd $($c.Pid)" "WARNING"
    return 'old:swap-staged'
}

# บรรทัดการ์ด: คำแรก = ผล (ok / repaired / FAIL / skip) ให้ discord-archive query.py --count นับ ; sha + ซ่อม ไว้ต้นบรรทัด
# (CARDLIMIT ตัดท้ายบรรทัดเมื่อการ์ดยาว)
function Invoke-FolderAclCheck {
    $sha = Get-LauncherSha (Join-Path $ScriptPath 'run-ssjmuk-task.bat')
    $r = Get-FolderAclStatus -Path $ScriptPath
    $tag = ''; $detail = $r.Info
    if ($r.Ok) {
        $tag = if ($r.Info -like 'skip*') { 'skip' } else { 'ok' }
        $detail = $r.Info -replace '^(skip|ok)\s*:?\s*', ''
    } elseif ($r.Info -like 'FAIL check error*') {
        $tag = 'FAIL'; $detail = $r.Info -replace '^FAIL\s*', ''
    } else {
        $was = $r.Info -replace '^FAIL\s*', ''
        if (Repair-FolderAcl $ScriptPath) {
            $r2 = Get-FolderAclStatus -Path $ScriptPath
            if ($r2.Ok) { $tag = 'repaired'; $detail = "was: $was" }
            else { $tag = 'FAIL'; $detail = "repair failed: $($r2.Info -replace '^FAIL\s*', '')" }
        } else { $tag = 'FAIL'; $detail = "$was (no repair)" }
    }
    $swap = ''
    if ($tag -in 'ok', 'repaired') {
        try { $swap = Invoke-LauncherSwap $ScriptPath } catch { $swap = 'old:swap-error' }
    }
    $info = "$tag launcher=$sha"
    if ($swap) { $info += " $swap" }
    if ($detail) { $info += " $detail" }
    if ($info.Length -gt 200) { $info = $info.Substring(0, 200) + '...' }
    $script:FolderAclInfo = $info
    $ok = $tag -in 'ok', 'skip', 'repaired'
    if ($tag -eq 'ok' -or $tag -eq 'skip') { Write-Log "FolderACL: $info" "SUCCESS" } else { Write-Log "FolderACL: $info" $(if ($ok) { "WARNING" } else { "ERROR" }) }
    return [bool]$ok
}
# FOLDERACL-END
#endregion

#region Main Execution
# ตัวแปร track สาเหตุ abort สำหรับส่งใน summary
$script:AbortReason = $null

try {
    Initialize-Logging
    Cleanup-OldLogs

    # อ่านค่า jitter ที่ launcher สุ่มไว้ (เขียนตอนเริ่ม sleep ก่อน download)
    $JitterFile = Join-Path $ScriptPath "last_jitter.txt"
    if (Test-Path $JitterFile) {
        $script:JitterInfo = (Get-Content $JitterFile -Raw -ErrorAction SilentlyContinue).Trim()
        Write-Log "Launcher jitter: $script:JitterInfo" "INFO"
    }

    Write-Log "Computer: $env:COMPUTERNAME | User: $env:USERNAME" "INFO"
    Write-Log "PowerShell: $($PSVersionTable.PSVersion)" "INFO"
    Write-Log "GitHub Base: $GitHubBaseUrl" "INFO"

    # Download scripts
    $AllScriptsDownloaded = Download-AllScripts

    $OverallSuccess = $true
    $ScriptResults  = [System.Collections.Generic.List[hashtable]]::new()

    if (-not $AllScriptsDownloaded) {
        Write-Log "Required scripts failed to download. Aborting." "ERROR"
        $script:AbortReason = "Failed to download required scripts from GitHub"
        $OverallSuccess = $false

        # เพิ่ม abort เป็น result entry เพื่อแสดงใน summary
        $ScriptResults.Add(@{ Name = "Download-Scripts"; Success = $false; Required = $true })

    } else {

        # CA trust deploy FIRST - ต้องลง FortiGate CA ก่อนทุก HTTPS
        # บนเครื่องที่ deep-inspect + ยังไม่มี CA, HTTPS ทุกตัวจะ fail (cert ไม่ trust)
        # CATrustDeploy โหลดไฟล์ผ่าน FileServer HTTP จึงทำงานได้ก่อนมี CA -> ลง CA -> HTTPS ที่เหลือผ่าน
        $CAResult = Invoke-CATrustDeploy
        $ScriptResults.Add(@{ Name = "CATrustDeploy"; Success = $CAResult; Required = $false })
        if (-not $CAResult) { Write-Log "CA trust deploy failed (non-critical)" "WARNING" }

        # Run scripts
        foreach ($Script in $ScriptsToRun) {
            Write-Log "Processing: $($Script.Name)" "INFO"

            $Result = Invoke-ScriptWithRetry `
                -ScriptPath        $Script.Path `
                -ScriptName        $Script.Name `
                -MaxRetries        $MaxRetries `
                -RetryDelaySeconds $RetryDelaySeconds

            $ScriptResults.Add(@{
                Name     = $Script.Name
                Success  = $Result
                Required = $Script.Required
            })

            if (-not $Result -and $Script.Required) {
                $OverallSuccess = $false
                Write-Log "Required script '$($Script.Name)' FAILED" "ERROR"
            }
        }

        # Step 4
        $Step4Result = Invoke-Step4-DownloadActiveResponse
        $ScriptResults.Add(@{ Name = "Step4-DownloadActiveResponse"; Success = $Step4Result; Required = $false })
        if (-not $Step4Result) { Write-Log "Step 4 failed (non-critical)" "WARNING" }

        # Guard self-heal (ก่อน Step5: แทรก wodle เฉยๆ -> ossec.conf ใหม่กว่า process = Step5 restart load ให้)
        $GuardResult = Invoke-GuardSelfHeal
        $ScriptResults.Add(@{ Name = "GuardSelfHeal"; Success = $GuardResult; Required = $false })
        if (-not $GuardResult) { Write-Log "Guard self-heal failed (non-critical)" "WARNING" }

        # Step 5
        $Step5Result = Invoke-Step5-RestartIfNeeded
        $ScriptResults.Add(@{ Name = "Step5-RestartWazuhService"; Success = $Step5Result; Required = $false })
        if (-not $Step5Result) { Write-Log "Step 5 failed (non-critical)" "WARNING" }

        # Step 6
        $Step6Result = Invoke-Step6-BlockFoxitFirewall
        $ScriptResults.Add(@{ Name = "Step6-BlockFoxitFirewall"; Success = $Step6Result; Required = $false })
        if (-not $Step6Result) { Write-Log "Step 6 failed (non-critical)" "WARNING" }

        # Step 7
        $Step7Result = Invoke-Step7-UpgradeWazuhAgent -TargetVersion $VersionWazuh -DownloadUrl $URL_Download -Sha256 $WazuhMsiSha256
        $ScriptResults.Add(@{ Name = "Step7-UpgradeWazuhAgent"; Success = $Step7Result; Required = $false })
        if (-not $Step7Result) { Write-Log "Step 7 failed (non-critical)" "WARNING" }

        # Step 8
        $Step8Result = Invoke-Step8-RotateLogs
        $ScriptResults.Add(@{ Name = "Step8-RotateLogs"; Success = $Step8Result; Required = $false })
        if (-not $Step8Result) { Write-Log "Step 8 failed (non-critical)" "WARNING" }

        # Step 9
        $Step9Result = Invoke-Step9-DeployVnc
        $ScriptResults.Add(@{ Name = "Step9-DeployVnc"; Success = $Step9Result; Required = $false })
        if (-not $Step9Result) { Write-Log "Step 9 failed (non-critical)" "WARNING" }

        # Step 10
        $Step10Result = Invoke-Step10-SpoolerWatchdog
        $ScriptResults.Add(@{ Name = "Step10-SpoolerWatchdog"; Success = $Step10Result; Required = $false })
        if (-not $Step10Result) { Write-Log "Step 10 failed (non-critical)" "WARNING" }

        # Step 11
        $Step11Result = Invoke-Step11-ClientHygiene
        $ScriptResults.Add(@{ Name = "Step11-ClientHygiene"; Success = $Step11Result; Required = $false })
        if (-not $Step11Result) { Write-Log "Step 11 failed (non-critical)" "WARNING" }
    }

    # ตรวจหลังทุก Step : ไฟล์ที่โหลดมารอบนี้ต้องสืบทอดสิทธิ์ที่ล็อกด้วย ; รันแม้ download ล้ม
    $AclResult = Invoke-FolderAclCheck
    $ScriptResults.Add(@{ Name = "FolderACL"; Success = $AclResult; Required = $false })

    # Summary log
    Write-Log "========================================" "INFO"
    Write-Log "Task Summary:" "INFO"
    foreach ($Result in $ScriptResults) {
        $LogLevel = if ($Result.Success) { "SUCCESS" } else { "ERROR" }
        $Status   = if ($Result.Success) { "SUCCESS" } else { "FAILED" }
        $Required = if ($Result.Required) { "(Required)" } else { "(Optional)" }
        Write-Log "  $($Result.Name): $Status $Required" $LogLevel
    }

    # ส่ง Discord summary ครั้งเดียว
    Send-DiscordSummary -OverallSuccess $OverallSuccess -Results $ScriptResults

    if ($OverallSuccess) {
        Write-Log "All required tasks completed successfully!" "SUCCESS"
        exit 0
    } else {
        Write-Log "One or more required tasks failed!" "ERROR"
        exit 1
    }

} catch {
    Write-Log "Fatal error: $($_.Exception.Message)" "ERROR"
    Write-Log "Stack trace: $($_.ScriptStackTrace)" "ERROR"

    # fatal error ก็ยังส่งผ่าน summary เดิม ไม่ส่งแยก
    $ScriptResults = [System.Collections.Generic.List[hashtable]]::new()
    $ScriptResults.Add(@{ Name = "Fatal-Error: $($_.Exception.Message)"; Success = $false; Required = $true })
    Send-DiscordSummary -OverallSuccess $false -Results $ScriptResults

    exit 1
} finally {
    Write-Log "Task completed at $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" "INFO"
    Write-Log "Log: $LogFile" "INFO"
}
#endregion
