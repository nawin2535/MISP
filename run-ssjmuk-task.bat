@echo off
setlocal EnableDelayedExpansion

REM ============================================================================
REM AUTO-ELEVATE: Re-launch as Administrator if not already elevated
REM ============================================================================
PowerShell.exe -NoProfile -ExecutionPolicy Bypass -Command ^
    "$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); exit ([int](-not $isAdmin))"

if errorlevel 1 (
    echo Requesting Administrator privileges...
    PowerShell.exe -NoProfile -ExecutionPolicy Bypass -Command ^
        "Start-Process cmd.exe -ArgumentList '/c \"%~f0\"' -Verb RunAs -Wait"
    exit /b
)

REM ============================================================================
REM JITTER: กระจายเวลาไม่ให้ทุกเครื่องดึง GitHub ชน 10:00 พร้อมกัน (กัน HTTP 429)
REM ต้องอยู่ก่อน GitHub hit แรก (self-update)
REM Gate ด้วย IsSystem: scheduled task รันเป็น SYSTEM -> jitter ยิง; admin double-click
REM test รันเป็น user -> skip (ชี้ขาดแน่นอน ไม่ขึ้นกับ session/desktop)
REM ============================================================================
PowerShell.exe -NoProfile -ExecutionPolicy Bypass -Command ^
    "$jf='%~dp0last_jitter.txt'; if ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) { $s = Get-Random -Minimum 0 -Maximum 900; Set-Content -Path $jf -Value $s -Encoding ascii; Write-Host ('Jitter: sleeping ' + $s + ' sec (anti-429)...'); Start-Sleep -Seconds $s } else { Set-Content -Path $jf -Value 'skip' -Encoding ascii; Write-Host 'Not SYSTEM (manual/test) - skipping jitter' }"

REM Configuration
set SCRIPT_DIR=%~dp0
set GITHUB_BASE=https://raw.githubusercontent.com/nawin2535/MISP/refs/heads/main
REM File server (primary source) - ควรตรงกับ FileServerBaseUrl ใน ssjmuk-task.ps1
REM ว่าง = ข้าม primary ไป GitHub ตรง. FS ตาย/ช้า = timeout 10s fallback GitHub อัตโนมัติ
set FILESERVER_BASE=http://cyberupdate-mdo.moph.go.th:19080
set PS_SCRIPT=%SCRIPT_DIR%ssjmuk-task.ps1
set MAX_RETRIES=5
set RETRY_DELAY=10

REM RUNAS-BEGIN
REM SYSTEM (scheduled task) has nobody to press a key: pause would hang the task until ExecutionTimeLimit (default 72h)
REM and MultipleInstances IgnoreNew would skip the next daily runs. Full paths: cwd is this folder and cmd searches cwd first.
set "RUN_AS_SYSTEM="
"%SystemRoot%\System32\whoami.exe" /user | "%SystemRoot%\System32\find.exe" /i "S-1-5-18" >nul 2>&1
if not errorlevel 1 set "RUN_AS_SYSTEM=1"
REM RUNAS-END

REM ============================================================================
REM SELF-UPDATE: Download latest version of this script from GitHub
REM ============================================================================
echo Checking for script updates...

set SELF_NEW=%SCRIPT_DIR%run-ssjmuk-task.new.bat
set SELF_CURRENT=%~f0

REM Download latest .bat: file server primary -> GitHub fallback (size + HTML-page reject)
PowerShell.exe -NoProfile -ExecutionPolicy Bypass -Command ^
    "$ProgressPreference='SilentlyContinue'; $dst='%SELF_NEW%'; $fs='%FILESERVER_BASE%'; $gh='%GITHUB_BASE%'; $srcs=@(); if($fs -and $fs -notmatch '<host>'){ $srcs+=,@('FileServer',($fs+'/run-ssjmuk-task.bat'),10) }; $srcs+=,@('GitHub',($gh+'/run-ssjmuk-task.bat'),60); $ok=$false; foreach($s in $srcs){ try{ if(Test-Path $dst){Remove-Item $dst -Force}; Invoke-WebRequest -Uri $s[1] -OutFile $dst -UseBasicParsing -TimeoutSec $s[2] -ErrorAction Stop; $valid=(Test-Path $dst) -and ((Get-Item $dst).Length -gt 1000); if($valid){ $c=Get-Content $dst -Raw; $hd=$c.Substring(0,[Math]::Min(256,$c.Length)); if($hd -match '(?i)<html|<head|<body|Too Many Requests|Rate limit'){$valid=$false} }; if($valid){ Write-Host ('SELF-FETCH-SOURCE: '+$s[0]); $ok=$true; break } }catch{ Write-Host ('  self fetch fail from '+$s[0]) } }; if($ok){exit 0}else{exit 1}"

if %ERRORLEVEL% EQU 0 (
    REM เปรียบเทียบว่าไฟล์ต่างกันไหม
    fc /b "%SELF_CURRENT%" "%SELF_NEW%" >nul 2>&1
    if errorlevel 1 (
        echo UPDATE FOUND: Re-launching updated script...
        REM สร้าง helper bat เพื่อ overwrite แล้ว re-launch
        REM Updater lives in this locked folder, not TEMP: for SYSTEM that is C:\Windows\Temp where users can pre-create this name.
        (
            echo @echo off
            echo timeout /t 2 /nobreak ^>nul
            echo copy /y "%SELF_NEW%" "%SELF_CURRENT%" ^>nul
            echo del "%SELF_NEW%"
            echo start "" cmd.exe /c "%SELF_CURRENT%"
        ) > "%SCRIPT_DIR%ssjmuk-updater.bat"
        start "" cmd.exe /c "%SCRIPT_DIR%ssjmuk-updater.bat"
        exit /b
    ) else (
        echo SUCCESS: Script is already up to date
        del "%SELF_NEW%" >nul 2>&1
    )
) else (
    echo WARNING: Could not check for updates, continuing with current version...
)

echo ============================================================================
echo Sysmon Task Runner - Downloading from GitHub
echo ============================================================================
echo.

REM ============================================================================
REM LOCK PERMISSION: SYSTEM / Administrators แก้ได้ ; Users อ่าน+รันอย่างเดียว
REM โฟลเดอร์นี้มีสคริปต์ที่ SYSTEM รัน (task 10:00 + spooler watchdog ทุก 30 นาที) -> ผู้ใช้แก้ได้ = ยกสิทธิ์เป็น SYSTEM
REM เดิม grant Users F แต่ "%SCRIPT_DIR%" ลงท้าย \ ทำให้ icacls ล้มเงียบทุกรอบ ; ที่เขียนได้จริง = Authenticated Users:(M)
REM สืบทอดจาก C:\ -> ตัดการสืบทอด + ใช้ SID (ไม่ขึ้นกับภาษา Windows) + reset ไฟล์ข้างใน + owner เป็น Administrators
REM ข้ามโฟลเดอร์ที่มี .git (working copy ของ admin แก้แบบไม่ elevate ; บัญชี admin ยก UAC เองได้อยู่แล้ว)
REM ท่อน ACL-BEGIN..END เป็น ASCII ล้วน: cmd ที่ codepage 65001 อ่านบรรทัดภาษาไทยแล้วเลื่อนตำแหน่งผิด (smoke 30 พ.ย. 69)
REM smoke: repo CSOC vnc-helpdesk\tests\test-launcher-acl.ps1 (รันบรรทัดระหว่าง ACL-BEGIN / ACL-END กับโฟลเดอร์ทดสอบ)
REM ============================================================================
echo Locking permissions for %SCRIPT_DIR%...

if not exist "%SCRIPT_DIR%" (
    mkdir "%SCRIPT_DIR%" 2>nul
    if errorlevel 1 (
        echo ERROR: Cannot create directory %SCRIPT_DIR%
        if not defined RUN_AS_SYSTEM pause
        exit /b 1
    )
)

REM ACL-BEGIN
REM ASCII only in this block. ACEs with parentheses live in variables read as !X! so (OI)(CI) cannot close the if-block.
REM No goto/label: this file is LF and cmd can miss labels in LF files.
REM Lock only a folder named install-sysmon: run from a drive root, ACL_DIR would be "C:" = the current directory
REM and "C:\*" /reset /T would rewrite the whole drive ; run from Desktop/Downloads it would lock the user out.
REM Grant before /inheritance:r so the folder is never left without an ACE if one call fails.
set "ACL_DIR=%SCRIPT_DIR:~0,-1%"
set "ACE_SYS=*S-1-5-18:(OI)(CI)F"
set "ACE_ADM=*S-1-5-32-544:(OI)(CI)F"
set "ACE_USR=*S-1-5-32-545:(OI)(CI)RX"
REM Exact DACL (same SDDL as FOLDERACL in ssjmuk-task.ps1): icacls keeps other explicit ACEs such as a user grant.
REM Writes the DACL section only (no owner privilege needed). icacls lines stay as fallback if PowerShell fails.
set "ACL_PS=$d=$env:ACL_DIR; $a=Get-Acl -LiteralPath $d; $a.SetSecurityDescriptorSddlForm('D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)', 'Access'); (Get-Item -LiteralPath $d -Force).SetAccessControl($a)"
set "ACL_MODE=other"
if /i "!ACL_DIR:~-15!"=="\install-sysmon" set "ACL_MODE=lock"
if exist "%SCRIPT_DIR%.git\" set "ACL_MODE=dev"
if "!ACL_MODE!"=="dev" echo SKIP: dev working copy [.git] - permissions unchanged
if "!ACL_MODE!"=="other" echo SKIP: folder is not install-sysmon - permissions unchanged
if "!ACL_MODE!"=="lock" (
    "%SystemRoot%\System32\icacls.exe" "!ACL_DIR!" /grant:r "!ACE_SYS!" "!ACE_ADM!" "!ACE_USR!" >nul 2>&1
    "%SystemRoot%\System32\icacls.exe" "!ACL_DIR!" /inheritance:r >nul 2>&1
    "%SystemRoot%\System32\icacls.exe" "!ACL_DIR!" /remove:g *S-1-5-11 >nul 2>&1
    "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "!ACL_PS!" >nul 2>&1
    "%SystemRoot%\System32\icacls.exe" "!ACL_DIR!\*" /reset /T /C /Q >nul 2>&1
    "%SystemRoot%\System32\icacls.exe" "!ACL_DIR!" /setowner *S-1-5-32-544 /T /C /Q >nul 2>&1
    echo SUCCESS: Permissions locked - SYSTEM/Administrators F, Users RX
)
REM ACL-END

REM ลบ read-only attribute ของทุกไฟล์ใน folder
attrib -R "%SCRIPT_DIR%*.*" /S >nul 2>&1

REM ============================================================================
REM PRE-FLIGHT CHECK: Verify directory is writable
REM ============================================================================
if exist "%SCRIPT_DIR%write_test.tmp" del "%SCRIPT_DIR%write_test.tmp" >nul 2>&1
echo. > "%SCRIPT_DIR%write_test.tmp" 2>nul
if errorlevel 1 (
    echo ============================================================================
    echo ERROR: Still no write permission to %SCRIPT_DIR% after auto-fix
    echo Please contact your system administrator
    echo ============================================================================
    if not defined RUN_AS_SYSTEM pause
    exit /b 1
) else (
    del "%SCRIPT_DIR%write_test.tmp" >nul 2>&1
    echo SUCCESS: Directory is writable
)

echo.

REM ============================================================================
REM Download ssjmuk-task.ps1: file server primary -> GitHub fallback (+ parse-check)
REM stage .tmp -> integrity (size / HTML-reject / PowerShell parse) -> commit
REM ไฟล์เสีย/partial ไม่ทับตัวจริง; FS ตาย/ช้า = timeout 10s fallback GitHub อัตโนมัติ
REM ============================================================================
echo Downloading ssjmuk-task.ps1 (file server first, GitHub fallback)...

PowerShell.exe -NoProfile -ExecutionPolicy Bypass -Command ^
    "$ProgressPreference='SilentlyContinue'; $dst='%PS_SCRIPT%'; $tmp=$dst+'.tmp'; $fs='%FILESERVER_BASE%'; $gh='%GITHUB_BASE%'; $srcs=@(); if($fs -and $fs -notmatch '<host>'){ $srcs+=,@('FileServer',($fs+'/ssjmuk-task.ps1'),10,1) }; $srcs+=,@('GitHub',($gh+'/ssjmuk-task.ps1'),60,%MAX_RETRIES%); $ok=$false; foreach($s in $srcs){ for($a=1;$a -le $s[3];$a++){ try{ if(Test-Path $tmp){Remove-Item $tmp -Force}; Invoke-WebRequest -Uri $s[1] -OutFile $tmp -UseBasicParsing -TimeoutSec $s[2] -ErrorAction Stop; $valid=$true; if(-not(Test-Path $tmp)){$valid=$false} elseif((Get-Item $tmp).Length -lt 5000){$valid=$false} else{ $c=Get-Content $tmp -Raw; if([string]::IsNullOrWhiteSpace($c)){$valid=$false} else{ $hd=$c.Substring(0,[Math]::Min(512,$c.Length)); if($hd -match '(?i)<html|<head|<body|Too Many Requests|Rate limit'){$valid=$false} else{ $t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseInput($c,[ref]$t,[ref]$e); if($e -and $e.Count -gt 0){$valid=$false} } } }; if($valid){ Move-Item $tmp $dst -Force; Write-Host ('PS-FETCH-SOURCE: '+$s[0]); $ok=$true; break } else{ Write-Host ('  ps integrity fail from '+$s[0]) } }catch{ Write-Host ('  ps fetch fail from '+$s[0]+': '+$_.Exception.Message) }; if($a -lt $s[3]){ Start-Sleep -Seconds %RETRY_DELAY% } }; if($ok){break} }; if($ok){exit 0}else{exit 1}"

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo ============================================================================
    echo ERROR: Failed to download ssjmuk-task.ps1 from all sources file server + GitHub
    echo ============================================================================
    if not defined RUN_AS_SYSTEM pause
    exit /b 1
)
echo.
echo ============================================================================
echo Running ssjmuk-task.ps1 with Execution Policy Bypass
echo ============================================================================
echo.

if not exist "%PS_SCRIPT%" (
    echo ERROR: Script file not found: %PS_SCRIPT%
    if not defined RUN_AS_SYSTEM pause
    exit /b 1
)

REM Clear Hidden/System attributes ก่อนรัน script
attrib -H -S "%SCRIPT_DIR%*.ps1" >nul 2>&1
attrib -H -S -I "%SCRIPT_DIR%*.ps1" >nul 2>&1

REM รัน script
PowerShell.exe -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%"

set EXIT_CODE=%ERRORLEVEL%

if %EXIT_CODE% EQU 0 (
    echo.
    echo ============================================================================
    echo Script completed successfully!
    echo ============================================================================
) else (
    echo.
    echo ============================================================================
    echo Script completed with errors. Check logs in: %SCRIPT_DIR%logs\
    echo ============================================================================
)

endlocal
exit /b %EXIT_CODE%
