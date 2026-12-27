## Before you proceed to step 1, you must have the wazuh agent installed.
## ----------------------------------------------------------
## step 1 : ##
Write-Output "#### Install Sysmon & Config Wazuh Agent : ####"
Write-Output "#### Step1 : download sysmon & sysmon_config ####"
# Enable execution Policy
Set-ExecutionPolicy RemoteSigned -Scope CurrentUser -Force
## Get-ExecutionPolicy

# Define function to find the system drive
$SystemDrive = (Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Root -match '^[A-Z]:\\$' } | Select-Object -First 1).Root -replace ':\\', ''

# Define installation directory
$InstallDir = "${SystemDrive}:\install-sysmon"

# Check if the directory exists, if not, create it
if (!(Test-Path -Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}

# Sources: office file server first (plain HTTP, works before internet login and without the firewall CA), GitHub when outside the office
$FleetSources = @("http://cyberupdate-mdo.moph.go.th:19080", "https://raw.githubusercontent.com/nawin2535/MISP/refs/heads/main")

function Get-FleetFile([string]$RelPath, [string]$OutFile, [string]$MustContain) {
    # MustContain: a login page or an error page also answers HTTP 200 -> never keep it as a script
    $tmp = "${OutFile}.new"
    foreach ($src in $FleetSources) {
        try {
            Invoke-WebRequest -Uri "$src/$RelPath" -OutFile $tmp -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
            if (-not [IO.File]::ReadAllText($tmp).Contains($MustContain)) { throw "unexpected content" }
            Move-Item -LiteralPath $tmp -Destination $OutFile -Force -ErrorAction Stop
            Write-Output "Downloaded $RelPath from $src"
            $script:FleetFileOk = $true
            return
        } catch {
            Write-Output "Warning: $RelPath from $src - $($_.Exception.Message)"
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
    }
    $script:FleetFileOk = $false
}

function Expand-SignedSysmon([string]$Zip) {
    try { Expand-Archive -Path $Zip -DestinationPath $InstallDir -Force -ErrorAction Stop } catch { return $false }
    foreach ($exe in "Sysmon.exe", "Sysmon64.exe") {
        $sig = Get-AuthenticodeSignature -LiteralPath "${InstallDir}\$exe" -ErrorAction SilentlyContinue
        if (-not $sig -or $sig.Status -ne "Valid" -or "$($sig.SignerCertificate.Subject)" -notmatch "O=Microsoft Corporation") {
            Remove-Item -LiteralPath "${InstallDir}\$exe" -Force -ErrorAction SilentlyContinue
            return $false
        }
    }
    return $true
}

# Sysmon.zip: from the USB if it is there, else from Microsoft ; run only when both exe are signed by Microsoft
$SysmonUrl = "https://download.sysinternals.com/files/Sysmon.zip"
$ZipPath = "${InstallDir}\Sysmon.zip"
$SysmonReady = $false
if (Test-Path -LiteralPath $ZipPath) {
    $SysmonReady = Expand-SignedSysmon $ZipPath
    Write-Output "Sysmon.zip already on this PC, signature ok: $SysmonReady"
}
if (-not $SysmonReady) {
    try {
        Invoke-WebRequest -Uri $SysmonUrl -OutFile $ZipPath -UseBasicParsing -ErrorAction Stop
        Write-Output "Downloaded Sysmon to ${ZipPath}"
    } catch {
        Write-Output "Error: Failed to download Sysmon"
        exit 1
    }
    if (-not (Expand-SignedSysmon $ZipPath)) {
        Write-Output "Error: Failed to extract Sysmon or signature is not valid"
        exit 1
    }
}

## Test : ##
## $InstallDir = "C:\install-sysmon"

# Download Sysmon configuration file
$ConfigPath = "${InstallDir}\sysmonconfig-export.xml"
Get-FleetFile "sysmonconfig-export-v2.xml" $ConfigPath "<Sysmon schemaversion"
if (-not $FleetFileOk) {
    Write-Output "Error: Failed to download Sysmon configuration"
    exit 1
}


## step 2 : ##
Write-Output "#### Step2 : Install Sysmon ####"
# Test  : Define installation directory
## $InstallDir = "C:\install-sysmon"

# Define installation directory
## $InstallDir = "${SystemDrive}\install-sysmon"
$SysmonExe = "${InstallDir}\Sysmon.exe"
$SysmonExe64 = "${InstallDir}\Sysmon64.exe"
$SysmonConfig = "${InstallDir}\sysmonconfig-export.xml"

# Install Sysmon with configuration
if ((Test-Path $SysmonExe) -and (Test-Path $SysmonConfig)) {
    & $SysmonExe -accepteula -i $SysmonConfig
    & $SysmonExe64 -accepteula -i $SysmonConfig
    Write-Output "Sysmon installed successfully with configuration."
} else {
    Write-Output "Error: Sysmon executable or configuration file not found."
    exit 1
}


## Before you proceed to step 3, you must have the wazuh agent installed.
## step 3 : ##
Write-Output "#### Step3 : Config wazuh agent for Sysmon & Active Response ####"

# Define ossec.conf path
$OssecConfPath = "${SystemDrive}:\Program Files (x86)\ossec-agent\ossec.conf"

## Test ##
## $OssecConfPath = "C:\Program Files (x86)\ossec-agent\ossec.conf"

# Define new localfile entry
$SysmonLine = @"
    <localfile>
        <location>Microsoft-Windows-Sysmon/Operational</location>
        <log_format>eventchannel</log_format>
    </localfile>
"@

$ActiveResponseLine = @"
    <active-response>
        <disabled>no</disabled>
        <repeated_offenders>60,300,600</repeated_offenders>
    </active-response>
"@

# Check if ossec.conf exists
if (Test-Path $OssecConfPath) {
    $OssecConfContent = Get-Content $OssecConfPath -Raw
    
    if ($OssecConfContent -notmatch [regex]::Escape($SysmonLine.Trim())) {
        
        # read and add custom code after localfile tag `</localfile>`
        $UpdatedContent = $OssecConfContent -replace '(</localfile>)(?![\s\S]*</localfile>)', "`$1`n$SysmonLine"
        
        # Save the updated content
        $UpdatedContent | Set-Content -Path $OssecConfPath -Encoding UTF8
        Write-Output "Updated ossec.conf with Sysmon event monitoring."
    } else {
        Write-Output "ossec.conf already contains Sysmon event monitoring entry."
    }

    if ($OssecConfContent -notmatch [regex]::Escape($ActiveResponseLine.Trim())) {
        
        # read and add custom code after localfile tag `</localfile>`
        $UpdatedContent = $OssecConfContent -replace '(</active-response>)(?![\s\S]*</active-response>)', "`$1`n$ActiveResponseLine"
        
        # Save the updated content
        $UpdatedContent | Set-Content -Path $OssecConfPath -Encoding UTF8
        Write-Output "Updated ossec.conf with Active response."
    } else {
        Write-Output "ossec.conf already contains Active response entry."
    }
} else {
    Write-Output "Error: ossec.conf file not found."
    exit 1
}


## step 4 : ##
Write-Output "#### Step4 : download action-script & block-malicious.ps1 ####"

## Define ActiveResonse Wazuh Directory : ##
$ActiveResponsePath = "${SystemDrive}:\Program Files (x86)\ossec-agent\active-response\bin"

## Test : ##
## $ActiveResponsePath = "C:\Program Files (x86)\ossec-agent\active-response\bin"

Get-FleetFile "wazuh/active-response/bin/action-script.bat" "${ActiveResponsePath}\action-script.bat" "block-malicious.ps1"
if (-not $FleetFileOk) {
    Write-Output "Error: Failed to download action-script"
    exit 1
}

Get-FleetFile "wazuh/active-response/bin/block-malicious.ps1" "${ActiveResponsePath}\block-malicious.ps1" "Wazuh Active Response"
if (-not $FleetFileOk) {
    Write-Output "Error: Failed to download block-malicious"
    exit 1
}


## step 5 : ##
Write-Output "#### Step5 : Restart Service ####"

try {
    ## Restart Wazuh Agent service ##
    Restart-Service -Name "WazuhSvc" -Force
    Write-Output "Success: WazuhSvc restarted successfully."
} catch {
    Write-Output "Error: Failed to restart WazuhSvc - $_"
}

try {
    ## Disable Execution Policy ##
    Set-ExecutionPolicy Restricted -Scope CurrentUser -Force
    Write-Output "Success: Execution Policy set to Restricted."
} catch {
    Write-Output "Error: Failed to change Execution Policy - $_"
}