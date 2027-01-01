<#
client-hygiene.ps1 - Step 11 ของ ssjmuk-task.ps1 (SYSTEM ทุกวัน 10:00) ดูแลเครื่องลูกข่าย 5 เรื่อง
repo นี้เป็น public: ไม่มีรหัส / IP / ชื่อเครื่อง ; เป้ารายเครื่องใช้ agent ID (คำแรกของ client.keys) เท่านั้น

1. browser   Chrome / Edge แบบติดตั้งทั้งเครื่อง ต่ำกว่า KEV ($ChromeMin / $EdgeMin) -> สั่ง updater ทำงานทันที
             (ผู้ใช้ส่วนใหญ่ไม่เคยเปิด Help > About) ; มีรุ่นใหม่รอ restart browser อยู่แล้ว (new_chrome.exe) = ไม่สั่งซ้ำ
             policy / service / task ที่ปิด updater: log อย่างเดียว จนถึง $BrowserFixFrom แล้วแก้เฉพาะเครื่องที่ยังต่ำกว่า KEV
2. wu        posture Windows Update ทุกเครื่อง = log อย่างเดียว ; agent ใน $WuFixAgents ตั้งแต่ $WuFixFrom (pilot):
             export .reg -> ลบ NoAutoUpdate -> service Disabled เป็น Manual -> UsoClient StartScan
3. proxyware agent ใน $ProxywareAgents: dfir Verify -> RESIDUE = Triage (ครั้งเดียว) -> remove -Apply -Unattended -> Verify
             สคริปต์ชุดเดียวกับคู่มือ (โฟลเดอร์ pup/ ของ repo นี้) pin SHA256 ; CLEAN = จด marker แล้วตรวจซ้ำทุก $PxRecheckDays วัน
4. actions   งานรายเครื่องที่รู้แผนล่วงหน้า (แทนการนัด VNC): $Actions -> โหลด actions/<ไฟล์> ตรวจ SHA256 -> รันจนสำเร็จ 1 ครั้ง
             (exit 0 = จด marker ; ไม่สำเร็จลองใหม่รอบถัดไป สูงสุด $ActMaxTries) ; สคริปต์เขียนผล 1 บรรทัด ASCII ขึ้นการ์ด act[...]
5. enroll    ลบไฟล์ใช้ครั้งเดียวของขั้นลงทะเบียน agent เมื่อ agent มี ID และต่อ manager อยู่ (ไม่ต่อ = รอรอบถัดไป)
ไฟล์ที่ SYSTEM รัน / backup / หลักฐาน อยู่ใต้ Program Files\SSJMUK (ผู้ใช้ทั่วไปเขียนไม่ได้)
  ไม่ใช้ C:\CSOC-DFIR แบบรันมือ: โฟลเดอร์ใต้ C:\ ผู้ใช้ทุกคนแก้ได้ = สลับสคริปต์ก่อน SYSTEM รันได้
output ASCII อย่างเดียว: ssjmuk-task อ่าน stdout ด้วย codepage ของเครื่อง ; บรรทัด SUMMARY ขึ้นการ์ด Discord (มี WARN = ไอคอนเตือน)
-Check = อ่านอย่างเดียว: ไม่แก้เครื่อง ไม่สั่ง updater ไม่โหลดไฟล์ (ทดสอบ / admin ดูผล)
exit: 0 = จบ (รวมกรณีมี WARN) ; 100 = error ภายใน (บรรทัดขึ้นต้น FAIL)
#>
param(
    [switch]$Check,
    [string]$FileServerBase,
    [string]$GitHubBase,
    [string]$AgentId,                                                  # ทดสอบเท่านั้น: แทนค่าจาก client.keys
    [string]$RegRoot = 'HKLM:\SOFTWARE',                               # ทดสอบเท่านั้น: HKCU:\Software\<smoke>
    [string]$StateDir = (Join-Path $env:ProgramFiles 'SSJMUK'),        # ทดสอบเท่านั้น
    [string]$SvcRegRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services',   # ทดสอบเท่านั้น: HKCU:\Software\<smoke>\Services
    [string]$LogPath,
    [datetime]$Today = (Get-Date).Date                                 # ทดสอบเท่านั้น
)

$ErrorActionPreference = 'Stop'
if (-not $LogPath) { $LogPath = Join-Path $PSScriptRoot 'logs\client-hygiene.log' }
$HygieneVersion  = 'v1 2026-12-18'
# KEV CVE-2026-125350 (0-optimize-claude/radar/advisories.json ของ CSOC) ; KEV ตัวถัดไป = แก้ 2 ค่านี้
$ChromeMin       = [version]'157.0.8103.50'
$EdgeMin         = [version]'157.0.0.0'
$BrowserFixFrom  = [datetime]'2026-12-01'
# pilot: Win11 22631.2715 แบบ PC 3 เครื่อง ; 080 / 113 = เครื่องเคส stealer ไม่ใช้เป็น pilot
$WuFixAgents     = @('030', '086', '087')
$WuFixFrom       = [datetime]'2026-12-01'
# เครื่องมือบล็อก update ล็อก key ของ service (pilot 4 ธ.ค. 2569: PAI ทุกกลุ่มรวม SYSTEM ได้แค่ KR -> Set-Service Access denied) ; ตรวจทุกเครื่อง (log อย่างเดียว) ; คืนการสืบทอด ACL เฉพาะ pilot ; ชื่อย่อ = token svclock= ในการ์ด
$WuSvcKeys       = [ordered]@{ wu = 'wuauserv'; medic = 'WaaSMedicSvc'; uso = 'UsoSvc' }
$WuMedicStart    = $true   # pilot: WaaSMedicSvc Start 4 -> 3 (ค่าเริ่ม Windows ; มีผลหลัง restart)
# Bright Data SDK: 036 (proxyware เคส ต.ค. 2569 ซ้ำ) / 063 (110012 พ.ย. 2569)
$ProxywareAgents = @('036', '063'); $PxRecheckDays = 7
# = proxyware-SHA256SUMS.txt ของคู่มือใน repo CSOC (proxyware v1.1 2569-11-27) ; test เทียบ 3 ทาง
$PxPins = [ordered]@{
    'pup-common.ps1'       = '47F1AF31C3CD63D5C860BB5A1339C9B03782E4CF55FF033853361313CF8BEA9E'
    'proxyware-common.ps1' = 'C86C609831936A0D6BA4BADF9981CEA3DEDB3884DA123293BBA9D2B87F0E297F'
    'proxyware-dfir.ps1'   = '408F658229ECDDE178F4F84CAD5693465433AA095C37679C4F2DEA238394E8D5'
    'proxyware-remove.ps1' = '157ECB8B56D448896AD63567B29C06F8664DF0D73ED42ACC7C400C8CA49F05AD'
}
# เป้า = Agents (agent ID) หรือ NameMatch (regex กับชื่อ agent = ทั้งกลุ่ม รวมเครื่องที่ลงใหม่ภายหลัง) ; งานใหม่ = ไฟล์ใน actions/ + 1 แถว (Id ห้ามซ้ำของเดิม ; แก้สคริปต์แล้วต้องรันใหม่ = เปลี่ยน Id)
$ActMaxTries = 5
$Actions = @(
    @{ Id = 'apc1'; Agents = @('041', '079', '086'); Daily = $true; File = '20261228-appctl.ps1'; Sha = '41EDB1900DB0477003B00C48CA6DFDF0CC6AAB9DAC92F3255E0557731A373BAF' }   # App Control audit ; แถวแรกเสมอ (การ์ดตัดท้าย) ; ถอน = ใส่ ID ใน $UndoAgents ของสคริปต์
    @{ Id = 'dom1'; Agents = @('066'); File = '20270104-domain-trace.ps1'; Sha = 'C29D656E11E08E01FF752DEC3549A3130CE54EBF907C18AEE5C637EAFCCC10D4' }   # อ่านอย่างเดียว: โดเมนที่ firewall บล็อกฝังอยู่ตรงไหนของ browser (user อนุมัติ 1 ม.ค. 70)
    @{ Id = 'extb2'; NameMatch = '.'; File = '20270104-ext-block.ps1'; Sha = '61DEB0A2832C4BB2FF31C7B26DB0A5D3FEC81D5131E5629970C1E2E799563CC0' }   # บล็อกส่วนขยายมัลแวร์ทุกเครื่อง รวมเครื่องใหม่ (user อนุมัติ 1 ม.ค. 70) ; ถอน = โหมด undo + เปลี่ยน Id
    @{ Id = 'extc1'; Agents = @('027', '041', '045', '046', '063', '121', '138', '143', '145', '154'); File = '20270104-ext-block-ytb.ps1'; Sha = '395769118B5975BD5466FA4502100FFCDD18F0FC0FDC05E7455F5AD44D7BBF69' }   # บล็อก Adblock for YouTube ตัวที่เสี่ยง เฉพาะเครื่องที่พบ (user อนุมัติ 1 ม.ค. 70) ; ถอน = โหมด undo + เปลี่ยน Id
    @{ Id = 'web1'; Agents = @('046', '140'); File = '20270104-web-info.ps1'; Sha = '07278F9B02BB6771730B25013D213D09C6A38F81E7B03B33EC7976C720B41496' }   # อ่านอย่างเดียว: เว็บที่เครื่องเปิดเองมีไว้ทำอะไร มีคนใช้ไหม (CVE-2026-145705)
    @{ Id = 'brow1'; Agents = @('026', '036', '045', '070', '081', '107', '111', '116', '120', '135', '145', '150', '156', '158'); File = '20270104-browser-stuck.ps1'; Sha = 'CA4485900D2D93F64794298E2735CCB4BA8CE010E05E96CEE0973669EA603180' }   # อ่านอย่างเดียว: Chrome / Edge ที่สั่งอัปเดตทุกวันแต่รุ่นไม่ขยับ ติดอะไร
    @{ Id = 'base1'; Agents = @('011', '056', '087', '103'); Daily = $true; File = '20270104-baseline-1.ps1'; Sha = '4C3F96A69BB9EE9F8E53AFC2FED15AB092AA8DB0793AA6E6B681FBD068B7CF3D' }   # นำร่อง 3 วันทำการ: ปิด AutoRun + บันทึก scheduled task (user อนุมัติ 1 ม.ค. 70)
    @{ Id = 'lic1'; NameMatch = '.'; File = '20261229-license.ps1'; Sha = '7CF00B53F1909990CA7BF166CB4A96549AD27403AC8558F19203D6DAB04EE38A' }   # อ่านอย่างเดียว: license Windows / Office ทั้งฟลีต แทน kms1 (user สั่ง 29 ธ.ค. 69) ; อยู่ต้นการ์ดกันถูกตัด ; ข้ามเครื่องผู้ดูแลในไฟล์
    @{ Id = 'wpsoff1'; Agents = @('135'); File = '20270104-wps-remove.ps1'; Sha = 'D2FEAB7B1877C40F38F516DE20B1F5C9C150632C6EB330E0F5643B0CA4BA4A38' }   # ถอน WPS Office + คืนการเปิดไฟล์ให้ Microsoft Office (user อนุมัติ 31 ธ.ค. 69) ; exit 2 = รอรอบหน้า (เปิดใช้อยู่ / ต้อง login ใหม่)
    @{ Id = 'svcoff1'; Agents = @('055'); File = '20270104-svc-orphan.ps1'; Sha = '3E0BB448CCDAA746B8F6720F727EDFBEA45ABF87E450330D9E935369FD0B2473' }   # ลบรายการ service ที่ไม่มีตัวไฟล์ + อ่านค่ายกเว้นของ Defender (user อนุมัติ 31 ธ.ค. 69)
    @{ Id = 'excf1'; Agents = @('137'); File = '20270104-excl-removable.ps1'; Sha = 'A7E0F8E2BE9943291D67774987F31B77A29187433AF7CA3E8E923C9A8535B008' }   # เอาข้อยกเว้น Defender ของไดรฟ์ F: (ช่อง USB) ออก (user อนุมัติ 1 ม.ค. 70) ; ถอน = -Mode undo + เปลี่ยน Id
    @{ Id = 'wu1'; Agents = @('016', '030', '037', '042', '051', '052', '060', '062', '066', '071', '086', '087', '092', '094', '101', '115', '116', '120', '127', '132', '134', '135', '138', '139', '147', '152', '154'); File = '20261225-wu-assist.ps1'; Sha = '2B58C9D7F4633948D34ADDA75E87566AD91097DA11C62546B75FDE91EA529FCA' }   # เหตุที่ Windows Update ค้าง (อ่าน) + คืน DoSvc / เปิดแจ้งเตือน restart เฉพาะ $FixAgents ในไฟล์
    @{ Id = 'prnfw1'; NameMatch = 'center'; File = '20261215-center-print-fw.ps1'; Sha = 'C5E7874AB6C502D68A03FF66BE92DB08ADE289CA72ECE614F62475C7B2F07EB3' }
    @{ Id = 'av1'; Agents = @('070', '141', '143', '146', '147', '037', '135', '145', '156'); Daily = $true; File = '20261223-av-state.ps1'; Sha = '025FCA9CEE48CFED17073DCFB2E4A5C7A5CB958CE17E79DBDD4F184452999A14' }   # เปิด Defender + ลงฐานข้อมูลเต็ม เฉพาะ $EnforceAgents ในไฟล์ (user อนุมัติ 24 ธ.ค.) ; อยู่ก่อน kms1 เพราะท้ายการ์ดถูกตัด
    @{ Id = 'rmt1'; Agents = @('017', '027', '028', '033', '034', '036', '038', '039', '040', '041', '042', '044', '049', '051', '053', '055', '060', '080', '081', '082', '090', '095', '098', '099', '101', '107', '114', '115', '117', '118', '119', '124', '125', '126', '134', '136', '145', '146', '147', '149', '151', '153', '154', '156', '158'); File = '20261223-remote-usage.ps1'; Sha = '10D2CD33055B8DF73CE95BC776F3C816675991CE53E6BB26F41D682B9E29E456' }   # อ่านอย่างเดียว: โปรแกรมรีโมตอื่นมีคนใช้จริงไหม (ไม่รวมเครื่อง admin 011 014 015)
    @{ Id = 'pup1'; Agents = @('042', '056', '062', '076', '084', '100', '101', '108', '144', '148', '151', '154'); File = '20261224-pup-evidence.ps1'; Sha = '07F1D61B9725E0A190E30ECD2E911ADFD2C873E6C7C51D7EE364BAF9F6A8DED7' }   # อ่านอย่างเดียว: หลักฐานโปรแกรมไม่พึงประสงค์ก่อนถอน
    @{ Id = 'stg1'; Agents = @('023', '027', '041', '045', '046', '063', '084', '121', '138', '143', '145', '154'); File = '20261224-ext-evidence.ps1'; Sha = '3510A9E0CAA37A6C800B220833B2145B417150C0E88C0983B502986EE2A7ECFF' }   # อ่านอย่างเดียว: ส่วนขยาย browser ในรายชื่อมัลแวร์
    @{ Id = 'extb1'; Agents = @('062', '063', '111'); Daily = $true; File = '20261224-ext-filecr.ps1'; Sha = '1B3D3DD294CDF9908A83DA9434AA072C65E3E134E1783168765C2568EC769CF3' }   # บล็อกส่วนขยายชุด FileCR (user อนุมัติ 24 ธ.ค.) ; Daily = เห็น on -> off บนการ์ด
    @{ Id = 'rmoff1'; Agents = @('017', '028', '033', '034', '036', '038', '040', '042', '044', '051', '053', '060', '082', '085', '107', '114', '115', '117', '118', '119', '134', '136', '146', '147', '153', '154', '156', '158'); Daily = $true; File = '20261224-remote-off.ps1'; Sha = '580646A058A61F61A565BA8A5C649ACC16B9258CE0AC8A5D8FA44FEFC960759C' }   # ปิด service โปรแกรมรีโมตที่ไม่มีคนใช้ (user อนุมัติ 24 ธ.ค.) ; มีการต่อเข้าใน 90 วัน = ไม่ปิด
    @{ Id = 'pupoff1'; Agents = @('100', '101', '111', '132', '148', '151'); File = '20261228-pup-remove.ps1'; Sha = 'EDE99A58150E05781A58D6689EED04AAF066DD5BED0DB95C9635068211D5E8C6' }   # ถอนโปรแกรมไม่พึงประสงค์ (user อนุมัติ 25 ธ.ค. 69 ; แผนรายเครื่องอยู่ในไฟล์) ; 154 รอผล rvinfo1
    @{ Id = 'wcoff1'; Agents = @('154'); File = '20261228-pup-remove.ps1'; Sha = 'EDE99A58150E05781A58D6689EED04AAF066DD5BED0DB95C9635068211D5E8C6' }   # Web Companion + driver BdDci 2 จังหวะ: รอบแรก exit 2 = รอ Restart ไม่ใช่ล้ม (user อนุมัติ 25 ธ.ค. 69)
    @{ Id = 'rvoff1'; Agents = @('151'); File = '20261229-rv-remove.ps1'; Sha = '4B50181BA5A98A8D5E81BC26131A14C8FD16EBBC245225A785026560615F06E0' }   # ถอน ReasonLabs เครื่องนำร่อง (user อนุมัติ 25 ธ.ค. 69) ; 084 ตามหลังผ่าน , 076 ต้องให้ Defender กลับมาก่อน
    @{ Id = 'rvinfo1'; Agents = @('076', '084', '151', '154'); File = '20261228-rv-info.ps1'; Sha = '890C4BD12CD78F3DF047B41172ED0BA7501A408F362605163613A344BFA91997' }   # อ่านอย่างเดียว: ReasonLabs + driver BdDci (154) ก่อนออกแบบการถอน
    @{ Id = 'aut1'; Agents = @('006', '012', '013', '016', '021', '022', '023', '024', '026', '030', '031', '032', '043', '045', '046', '047', '048', '050', '052', '054', '057', '058', '059', '061', '063', '066', '067', '071', '075', '077', '078', '079', '086', '091', '092', '093', '094', '096', '097', '102', '103', '104', '106', '109', '110', '111', '113', '116', '120', '121', '122', '123', '127', '132', '138', '139', '142', '152', '155', '159'); File = '20261224-autoruns.ps1'; Sha = 'F53BE19DCA09851BEE139EEDD5B1E7488FBD59F802E14290B68EC973A4C796AE' }   # อ่านอย่างเดียว: จุดฝังตัว ; เครื่องที่มีงานอื่น 24 ธ.ค. เพิ่มรอบถัดไป (การ์ดยาวเกิน)
    @{ Id = 'iso1'; NameMatch = '.'; Daily = $true; File = '20261218-isolate-inbound.ps1'; Sha = 'D514C31C80E5338EE9E414C1D73836C035678CB759B92E6F3C215EB31053B216' }   # Daily = รันทุกรอบ ไม่จด marker ไม่นับครั้ง (ปรับเครื่องให้ตรงค่าที่เปลี่ยนได้)
    @{ Id = 'isoo1'; Agents = @('143', '147', '152'); Daily = $true; File = '20261229-isolate-outbound.ps1'; Sha = '742B1A797735F80B4BEA4C8D243D748A4F9E185FE94D620F1DF0D58F88454A60' }   # ปิดขาออกไปวงเครื่องลูกข่าย เหลือ printer (28 ธ.ค. 69)
    @{ Id = 'dd1'; Agents = @('011', '030', '034', '046'); Daily = $true; File = '20261221-default-deny.ps1'; Sha = 'F7B7EF22B8D468E0E81505E35B7D49D7D8EEBE3D35B5CF944A07CBBF85DB8D29' }   # default-deny pilot : บล็อกขาเข้าจาก IP ที่ไม่มี agent ในวงลูกข่าย (รายการจาก manager) ; ปิดฉุกเฉิน dd_switch.py off
    @{ Id = 'ads1'; NameMatch = '.'; Daily = $true; File = '20261221-ads-off.ps1'; Sha = '8E2C8F800D8D9A5041C8AB10EBAE8ED046DDBF722657766946422AC565E8D0DF' }   # ปิดโฆษณา Windows รายผู้ใช้ (pilot 086/087 ผ่าน 21 ธ.ค.) ; Daily = เก็บผู้ใช้ที่ login ภายหลัง แต่ตั้งให้คนละครั้งเดียว
    @{ Id = 'mac1'; NameMatch = '.'; Daily = $true; File = '20261221-wifi-mac.ps1'; Sha = '01BF93963C280D1189B7378EB5082A20073C006CA2F32B61DC93F9A75675F8BA' }   # ปิด random MAC ของ Wi-Fi หน่วยงาน (ramp อยู่ในไฟล์)
    @{ Id = 'pm1'; Agents = @('018', '026', '031', '037', '081', '120', '135', '137', '156'); Daily = $true; File = '20261222-printmon.ps1'; Sha = 'A1A774FFFDA6BCC691AA78A9008445842F9F0DA8131086BA39638340EE4554AC' }   # PrinterMonitor เครื่องกลาง PC (ไม่รวม 035 laptop) ; token + โค้ดจาก Wazuh group PrintCenter ; ขยายครบ 8 เครื่อง 24 ธ.ค. ; 031 น้องลงเอง 18 ธ.ค. รับช่วง 24 ธ.ค.
)
$StateKey = Join-Path $RegRoot 'SSJMUK\ClientHygiene'
$Inv      = [Globalization.CultureInfo]::InvariantCulture
# service / task / updater / UsoClient แตะเฉพาะตอนรันจริง (RegRoot = HKLM) ; test ใช้ HKCU แตะแค่ registry ทดสอบ
$script:Live  = ($RegRoot -like 'HKLM:*') -and -not $Check
$script:Warn  = New-Object System.Collections.Generic.List[string]
$script:Parts = New-Object System.Collections.Generic.List[string]
$script:Svc   = @()

$Browsers = @(
    @{ Name = 'chrome'; Min = $ChromeMin; Guid = '{8A69D345-D564-463C-AFF1-A69D9E530F96}'; PolicyKey = 'Policies\Google\Update'
       Exe = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe")
       UserExe = 'AppData\Local\Google\Chrome\Application\chrome.exe'
       Svc = '^(gupdate|gupdatem|GoogleUpdater(Internal)?Service)'; Task = '^(GoogleUpdateTaskMachine|GoogleUpdaterTaskSystem)' }
    @{ Name = 'edge'; Min = $EdgeMin; Guid = '{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}'; PolicyKey = 'Policies\Microsoft\EdgeUpdate'
       Exe = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe")
       UserExe = $null
       Svc = '^(edgeupdate|edgeupdatem)$'; Task = '^MicrosoftEdgeUpdateTaskMachine' }
)

function Write-HyLog([string]$Msg) {
    try {
        $dir = Split-Path $LogPath
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        if ((Test-Path $LogPath) -and (Get-Item $LogPath).Length -gt 512KB) { Move-Item $LogPath "$LogPath.1" -Force }
        Add-Content -Path $LogPath -Value ('[{0}] {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss', $Inv), $Msg) -Encoding UTF8
    } catch { }
}

function Add-HyWarn([string]$Tag) {
    if (-not $script:Warn.Contains($Tag)) { $script:Warn.Add($Tag) }
    Write-HyLog "WARN $Tag"
}

# อ่านแค่คำแรก (agent ID) ห้าม log ทั้งบรรทัด: คำท้ายคือ key ของ agent
function Get-AgentId([string]$Path = (Join-Path ${env:ProgramFiles(x86)} 'ossec-agent\client.keys')) {
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    $first = Get-Content -LiteralPath $Path -TotalCount 1 -ErrorAction SilentlyContinue
    if ("$first" -match '^\s*(\d{3,})\s') { return $Matches[1] }
    ''
}

# ชื่อ agent (คำที่ 2 ของ client.keys) ใช้เลือกกลุ่มเครื่องใน $Actions (NameMatch) เท่านั้น ไม่พิมพ์ลง log / การ์ด
function Get-AgentName([string]$Path = (Join-Path ${env:ProgramFiles(x86)} 'ossec-agent\client.keys')) {
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    if ("$(Get-Content -LiteralPath $Path -TotalCount 1 -ErrorAction SilentlyContinue)" -match '^\s*\d{3,}\s+(\S+)') { return $Matches[1] }
    ''
}

function Get-RegValue([string]$Key, [string]$Name) {
    $p = Get-ItemProperty -LiteralPath $Key -Name $Name -ErrorAction SilentlyContinue
    if ($p) { return $p.$Name }
    $null
}

function Get-State([string]$Name) { Get-RegValue $StateKey $Name }

function Set-State([string]$Name, [string]$Value) {
    if (-not (Test-Path -LiteralPath $StateKey)) { New-Item -Path $StateKey -Force | Out-Null }
    New-ItemProperty -LiteralPath $StateKey -Name $Name -Value $Value -PropertyType String -Force | Out-Null
}

function Get-ExeVersion([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $null }
    try { return [version]("$((Get-Item -LiteralPath $Path).VersionInfo.ProductVersion)".Trim()) } catch { return $null }
}

function Get-SvcMode([string]$Name) {
    $s = $script:Svc | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
    if ($s) { return "$($s.StartMode)" }
    'none'
}

function Backup-RegKey([string]$Key, [string]$Tag) {
    $dir = Join-Path $StateDir 'hygiene-bck'
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $f = Join-Path $dir ('{0}_{1}.reg' -f $Tag, (Get-Date).ToString('yyyyMMdd_HHmmss', $Inv))
    $rk = $Key -replace '^HKLM:\\', 'HKLM\' -replace '^HKCU:\\', 'HKCU\'
    $null = & reg.exe export $rk $f /y 2>&1
    if ($LASTEXITCODE -ne 0) { throw "reg export failed ($LASTEXITCODE) $rk" }
    Write-HyLog "backup $rk -> $f"
}
# ---------------------------------------------------------------- 1. browser
function Get-PolicyBlocks($B) {
    $k = Join-Path $RegRoot $B.PolicyKey
    $out = @()
    # Update{GUID} ของแอปชนะ UpdateDefault ; 0 = ปิดอัปเดต, 2 = อัปเดตเมื่อผู้ใช้กดเองเท่านั้น (updater ตามรอบไม่ทำ)
    $app = Get-RegValue $k ('Update' + $B.Guid)
    $eff = if ($null -ne $app) { $app } else { Get-RegValue $k 'UpdateDefault' }
    if ($null -ne $eff -and [int]$eff -in 0, 2) { $out += "policy:Update=$eff" }
    $per = Get-RegValue $k 'AutoUpdateCheckPeriodMinutes'
    if ($null -ne $per -and [int]$per -eq 0) { $out += 'policy:CheckPeriod=0' }
    if ($null -ne (Get-RegValue $k ('TargetVersionPrefix' + $B.Guid))) { $out += 'policy:TargetVersionPrefix' }
    $out
}

function Get-UpdaterBlocks($B) {
    $out = @($script:Svc | Where-Object { $_.Name -match $B.Svc -and "$($_.StartMode)" -eq 'Disabled' } | ForEach-Object { "svc:$($_.Name)" })
    $out += @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match $B.Task -and "$($_.State)" -eq 'Disabled' } |
        ForEach-Object { "task:$($_.TaskName)" })
    $out
}

function Get-BrowserState($B) {
    $exe = @($B.Exe | Where-Object { Test-Path -LiteralPath $_ }) | Select-Object -First 1
    $st = [ordered]@{ Exe = $exe; Version = $null; Pending = $null; Stale = $false; Blocks = @() }
    if ($exe) {
        $st.Version = Get-ExeVersion $exe
        # Chrome / Edge ที่เปิดค้างตอนอัปเดต: รุ่นใหม่รอเป็น new_<exe> จนผู้ใช้ปิด browser
        $st.Pending = Get-ExeVersion (Join-Path (Split-Path $exe) ('new_' + (Split-Path $exe -Leaf)))
        $eff = if ($st.Pending -and $st.Pending -gt $st.Version) { $st.Pending } else { $st.Version }
        $st.Stale = [bool]($eff -and $eff -lt $B.Min)
        if ($st.Stale) { $st.Blocks = @(Get-PolicyBlocks $B) + @(Get-UpdaterBlocks $B) }
    }
    [pscustomobject]$st
}

# Chrome แบบติดตั้งรายผู้ใช้ (AppData): updater ของผู้ใช้คนนั้นต้องทำเอง SYSTEM สั่งแทนไม่ได้ -> นับให้คนเห็น
function Get-UserStaleCount($B) {
    if (-not $B.UserExe) { return 0 }
    $n = 0
    foreach ($d in @(Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue)) {
        $v = Get-ExeVersion (Join-Path $d.FullName $B.UserExe)
        if ($v -and $v -lt $B.Min) { $n++ }
    }
    $n
}

function Format-Blocks($Blocks) {
    $pol = @($Blocks | Where-Object { $_ -like 'policy:*' } | ForEach-Object { $_.Substring(7) })
    $nSvc = @($Blocks | Where-Object { $_ -like 'svc:*' }).Count
    $nTask = @($Blocks | Where-Object { $_ -like 'task:*' }).Count
    $p = @($pol)
    if ($nSvc) { $p += "svc-off:$nSvc" }
    if ($nTask) { $p += "task-off:$nTask" }
    '[' + ($p -join ',') + ']'
}

function Repair-BrowserPolicy($B, $Blocks) {
    $k = Join-Path $RegRoot $B.PolicyKey
    $pol = @($Blocks | Where-Object { $_ -like 'policy:*' })
    if (-not $pol.Count) { return }
    Backup-RegKey $k "$($B.Name)-policy"
    # ตั้ง Update{GUID}=1 (อนุญาตเฉพาะ browser ตัวนี้) แทนลบ UpdateDefault: แอปอื่นของ vendor คงตามที่เครื่องตั้งไว้
    if ($pol -match '^policy:Update=') { New-ItemProperty -LiteralPath $k -Name ('Update' + $B.Guid) -Value 1 -PropertyType DWord -Force | Out-Null }
    if ($pol -contains 'policy:CheckPeriod=0') { Remove-ItemProperty -LiteralPath $k -Name 'AutoUpdateCheckPeriodMinutes' }
    # ตรึงรุ่นอาจตั้งใจ (ระบบที่ต้องใช้รุ่นเก่า) -> ไม่แตะ ให้คนตัดสิน
    if ($pol -contains 'policy:TargetVersionPrefix') { Add-HyWarn "$($B.Name)-version-pinned" }
    Write-HyLog "$($B.Name) policy fixed: $($pol -join ',')"
}

function Repair-BrowserUpdater($Blocks) {
    if (-not $script:Live) { return }
    foreach ($s in @($Blocks | Where-Object { $_ -like 'svc:*' })) {
        Set-Service -Name $s.Substring(4) -StartupType Manual
        Write-HyLog "$s Disabled -> Manual"
    }
    foreach ($t in @($Blocks | Where-Object { $_ -like 'task:*' })) {
        Get-ScheduledTask -TaskName $t.Substring(5) | Enable-ScheduledTask | Out-Null
        Write-HyLog "$t enabled"
    }
}

# รอไม่เกิน $WaitSec แล้วปล่อยทำต่อเบื้องหลัง: ไม่ kill เพราะตัดกลางการติดตั้ง browser พังได้
function Start-BrowserUpdater($B, [int]$WaitSec = 300) {
    if ($B.Name -eq 'chrome') {
        $new = @(Get-ChildItem -Path "${env:ProgramFiles(x86)}\Google\GoogleUpdater\*\updater.exe", "$env:ProgramFiles\Google\GoogleUpdater\*\updater.exe" -ErrorAction SilentlyContinue |
            Sort-Object { Get-ExeVersion $_.FullName } -Descending | Select-Object -First 1)
        if ($new) { $exe = $new[0].FullName; $arg = '--wake --system' }
        else { $exe = "${env:ProgramFiles(x86)}\Google\Update\GoogleUpdate.exe"; $arg = '/ua /installsource scheduler' }
    } else { $exe = "${env:ProgramFiles(x86)}\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe"; $arg = '/ua /installsource scheduler' }
    if (-not (Test-Path -LiteralPath $exe)) { Add-HyWarn "$($B.Name)-no-updater"; return 'no-updater' }
    if (-not $script:Live) { return 'would-trigger' }
    $p = Start-Process -FilePath $exe -ArgumentList $arg -WindowStyle Hidden -PassThru
    $null = $p.Handle
    Write-HyLog "$($B.Name) updater started: $(Split-Path $exe -Leaf) $arg"
    if ($p.WaitForExit($WaitSec * 1000)) { return "exit$($p.ExitCode)" }
    'running'
}

function Invoke-Browser($B) {
    $st = Get-BrowserState $B
    $u = Get-UserStaleCount $B
    $user = if ($u) { " user-stale=$u" } else { '' }
    if ($u) { Add-HyWarn "$($B.Name)-user-install-stale" }
    if (-not $st.Exe) { $script:Parts.Add("$($B.Name)=none$user"); return }
    $ver = "$($st.Version)"
    if ($st.Pending -and $st.Pending -gt $st.Version) { $ver += ">$($st.Pending)" }
    if (-not $st.Stale) { $script:Parts.Add("$($B.Name)=$ver ok$user"); return }
    $act = 'stale'
    if ($st.Blocks.Count) {
        $blk = Format-Blocks $st.Blocks
        if ($Today -ge $BrowserFixFrom -and -not $Check) {
            Repair-BrowserPolicy $B $st.Blocks
            Repair-BrowserUpdater $st.Blocks
            $act += " fixed$blk"
        } else {
            $act += " blocked$blk"
            Add-HyWarn "$($B.Name)-updater-blocked"
        }
    }
    if ($Check) { $act += ' would-trigger' } else { $act += ' trigger=' + (Start-BrowserUpdater $B) }
    $script:Parts.Add("$($B.Name)=$ver $act$user")
}
# ---------------------------------------------------------------- 2. Windows Update
# ล็อก = SYSTEM ไม่มีสิทธิ์ SetValue ที่ตัว key หรือมี Deny เขียนให้ SY / BA / Everyone ; อ่าน ACL ไม่ได้ = ล็อก
# Get-Acl -LiteralPath กับ registry ใน PS 5.1 = "Cannot find path" ทั้งที่ key มี -> อ่านผ่าน .NET (ต้องการแค่ READ_CONTROL)
function Get-RegKeySd([string]$Key) {
    $k = Open-RegKeyAcl $Key 'ReadPermissions'
    if (-not $k) { return $null }
    try { $k.GetAccessControl() } finally { $k.Close() }
}

function Test-SvcKeyLocked([string]$Key) {
    if (-not (Test-Path -LiteralPath $Key)) { return $false }
    try {
        $allow = $false
        foreach ($r in (Get-RegKeySd $Key).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            if ([int]$r.PropagationFlags -band 2) { continue }
            $w = ([int64]$r.RegistryRights -band 0x2) -ne 0
            $sid = $r.IdentityReference.Value
            if ("$($r.AccessControlType)" -eq 'Deny') { if ($w -and $sid -in 'S-1-5-18', 'S-1-5-32-544', 'S-1-1-0') { return $true } }
            elseif ($w -and $sid -eq 'S-1-5-18') { $allow = $true }
        }
        return -not $allow
    } catch { return $true }
}

function Get-SvcLocks { @(foreach ($t in $WuSvcKeys.Keys) { if (Test-SvcKeyLocked (Join-Path $SvcRegRoot $WuSvcKeys[$t])) { $t } }) }

function Open-RegKeyAcl([string]$Key, [string]$Rights = 'ChangePermissions, ReadPermissions') {
    $hive, $sub = $Key -split ':\\', 2
    $base = if ($hive -eq 'HKLM') { [Microsoft.Win32.Registry]::LocalMachine } else { [Microsoft.Win32.Registry]::CurrentUser }
    # SetAccessControl ต้องการ handle แบบ writable (ReadWriteSubTree) แต่ขอสิทธิ์จริงแค่ $Rights
    $chk = if ($Rights -match 'Change') { 'ReadWriteSubTree' } else { 'ReadSubTree' }
    $base.OpenSubKey($sub, [Microsoft.Win32.RegistryKeyPermissionCheck]$chk, [System.Security.AccessControl.RegistryRights]$Rights)
}

function Set-RegKeyDacl([string]$Key, [string]$Sddl) {
    $rs = New-Object System.Security.AccessControl.RegistrySecurity
    $rs.SetSecurityDescriptorSddlForm($Sddl, [System.Security.AccessControl.AccessControlSections]::Access)
    $k = Open-RegKeyAcl $Key
    if (-not $k) { throw "registry key not found: $Key" }
    try { $k.SetAccessControl($rs) } finally { $k.Close() }
}

# เขียนเฉพาะ DACL (owner ไม่แตะ: เจ้าของแก้ DACL ได้เสมอ) ; 'D:AI' = ไม่ protected ไม่มี ACE ตรง -> ได้ ACE สืบทอดจาก Services
# เหมือนค่าเริ่ม Windows + ส่งต่อให้ key ลูก ; ไม่สำเร็จ = คืน SDDL เดิมจาก backup แล้ว throw
function Unlock-SvcKey([string]$Key, [string]$Tag) {
    $sd = Get-RegKeySd $Key
    $owner = $sd.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin 'S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {
        Add-HyWarn "wu-svc-owner-$Tag"; return
    }
    $dir = Join-Path $StateDir 'hygiene-bck'
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $old = $sd.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
    $f = Join-Path $dir ('svcacl-{0}_{1}.sddl' -f $Tag, (Get-Date).ToString('yyyyMMdd_HHmmss', $Inv))
    [IO.File]::WriteAllText($f, $old)
    Set-RegKeyDacl $Key 'D:AI'
    if (Test-SvcKeyLocked $Key) { Set-RegKeyDacl $Key $old; throw "svc key $Tag still locked after unlock (restored)" }
    Write-HyLog "svc key $Tag unlocked (backup $f)"
}

function Get-WuState {
    $wu = Join-Path $RegRoot 'Policies\Microsoft\Windows\WindowsUpdate'
    $au = Join-Path $wu 'AU'
    # Local GPO (Registry.pol, UTF-16) ที่มี NoAutoUpdate จะเขียนค่ากลับเองตอน policy refresh
    $pol = Join-Path $env:windir 'System32\GroupPolicy\Machine\Registry.pol'
    $polText = if (Test-Path -LiteralPath $pol) { [Text.Encoding]::Unicode.GetString([IO.File]::ReadAllBytes($pol)) } else { '' }
    [pscustomobject]@{
        NoAutoUpdate = Get-RegValue $au 'NoAutoUpdate'
        UseWUServer  = Get-RegValue $au 'UseWUServer'
        NoWuAccess   = Get-RegValue $wu 'DisableWindowsUpdateAccess'
        Wuauserv     = Get-SvcMode 'wuauserv'
        UsoSvc       = Get-SvcMode 'UsoSvc'
        GpoNoAuto    = $polText -match 'NoAutoUpdate'
        SvcLock      = @(Get-SvcLocks)
    }
}

function Test-WuBlocked($W) {
    ($null -ne $W.NoAutoUpdate -and [int]$W.NoAutoUpdate -ne 0) -or $W.Wuauserv -eq 'Disabled' -or $W.UsoSvc -eq 'Disabled' -or @($W.SvcLock).Count -gt 0
}

function Repair-Wu($W) {
    $wu = Join-Path $RegRoot 'Policies\Microsoft\Windows\WindowsUpdate'
    if ($null -ne $W.NoAutoUpdate -and [int]$W.NoAutoUpdate -ne 0) {
        Backup-RegKey $wu 'wu-policy'
        Remove-ItemProperty -LiteralPath (Join-Path $wu 'AU') -Name 'NoAutoUpdate'
        Write-HyLog 'NoAutoUpdate removed'
    }
    if ($W.GpoNoAuto) { Add-HyWarn 'wu-local-gpo-NoAutoUpdate' }
    foreach ($t in @($W.SvcLock)) { Unlock-SvcKey (Join-Path $SvcRegRoot $WuSvcKeys[$t]) $t }
    $mk = Join-Path $SvcRegRoot 'WaaSMedicSvc'
    if ($WuMedicStart -and (Test-Path -LiteralPath $mk) -and (Get-RegValue $mk 'Start') -eq 4) {
        Set-ItemProperty -LiteralPath $mk -Name 'Start' -Value 3
        Write-HyLog 'WaaSMedicSvc Start 4 -> 3 (after restart)'
    }
    if (-not $script:Live) { return }
    foreach ($n in 'wuauserv', 'UsoSvc') {
        if ((Get-SvcMode $n) -eq 'Disabled') { Set-Service -Name $n -StartupType Manual; Write-HyLog "service $n Disabled -> Manual" }
    }
    $uso = Join-Path $env:windir 'System32\UsoClient.exe'
    if (Test-Path -LiteralPath $uso) { Start-Process -FilePath $uso -ArgumentList 'StartScan' -WindowStyle Hidden; Write-HyLog 'UsoClient StartScan' }
}

function Invoke-Wu {
    $w = Get-WuState
    $nau = if ($null -eq $w.NoAutoUpdate) { '-' } else { "$($w.NoAutoUpdate)" }
    $txt = 'nau={0} wuauserv={1} uso={2} gpo={3}' -f $nau, $w.Wuauserv, $w.UsoSvc, $(if ($w.GpoNoAuto) { 'yes' } else { 'no' })
    if ("$($w.UseWUServer)" -eq '1') { $txt += ' wsus=1' }
    if ("$($w.NoWuAccess)" -eq '1') { $txt += ' noaccess=1' }
    # ต้น SUMMARY (ต่อจาก id=) : การ์ดยาวถูกตัดที่ 120 ตัว ท้าย wu[...] หาย
    if (@($w.SvcLock).Count) { $script:Parts.Insert(0, 'svclock=' + ($w.SvcLock -join '+')) }
    $act = ''
    if ($script:AgentId -in $WuFixAgents) {
        $bad = Test-WuBlocked $w
        if ($bad -and (Get-State 'WuFixed')) { Add-HyWarn 'wu-block-returned' }
        if ($Today -lt $WuFixFrom) { $act = ' pilot-from=' + $WuFixFrom.ToString('yyyy-MM-dd', $Inv) }
        elseif (-not $bad) { $act = ' pilot-ok' }
        elseif ($Check) { $act = ' would-fix' }
        else {
            Repair-Wu $w
            Set-State 'WuFixed' $Today.ToString('yyyy-MM-dd', $Inv)
            $act = ' fixed'
        }
    }
    $script:Parts.Add("wu[$txt$act]")
}

# ---------------------------------------------------------------- 3. proxyware (รายเครื่อง)
# Program Files สืบทอดสิทธิ์ Users = อ่าน/รันเท่านั้น ; reparse point = มีคนเตรียมทางเบี่ยงไว้ -> ไม่ใช้
function Initialize-SecureDir([string]$Dir) {
    foreach ($d in @((Split-Path $Dir), $Dir)) {
        if (Test-Path -LiteralPath $d) {
            if ((Get-Item -LiteralPath $d -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "reparse point: $d" }
        } else { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    }
}

function Save-PinnedFile([string]$Rel, [string]$Dst, [string]$Sha) {
    $srcs = @()
    if ($FileServerBase -and $FileServerBase -notmatch '<host>') { $srcs += , @("$FileServerBase/$Rel", 10) }
    if ($GitHubBase) { $srcs += , @("$GitHubBase/$Rel", 60) }
    $tmp = "$Dst.tmp"
    $ProgressPreference = 'SilentlyContinue'
    foreach ($s in $srcs) {
        try {
            Invoke-WebRequest -Uri $s[0] -OutFile $tmp -UseBasicParsing -TimeoutSec $s[1]
            $h = (Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash
            if ($h -eq $Sha) { Move-Item -LiteralPath $tmp -Destination $Dst -Force; Write-HyLog "fetched $Rel"; return $true }
            Write-HyLog "hash mismatch $Rel from $($s[0]) : $h"
        } catch { Write-HyLog "fetch fail $Rel from $($s[0]) : $($_.Exception.Message)" }
    }
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    $false
}

function Get-PxTools([string]$Dir) {
    Initialize-SecureDir $Dir
    foreach ($f in $PxPins.Keys) {
        $dst = Join-Path $Dir $f
        if ((Test-Path -LiteralPath $dst) -and (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash -eq $PxPins[$f]) { continue }
        if (-not (Save-PinnedFile "pup/$f" $dst $PxPins[$f])) { return $false }
    }
    $true
}

# process ลูกทุกตัวมีเพดานเวลา: ค้าง (เช่นตัวถอนเปิดหน้าต่างรอคลิก) แล้ว kill ; task หลักไม่ค้างข้ามวัน
function Invoke-PxChild([string]$Script, [string]$ArgLine, [int]$TimeoutSec) {
    $ps = Join-Path $PSHOME 'powershell.exe'
    $al = '-NoProfile -ExecutionPolicy Bypass -File "{0}" {1}' -f $Script, $ArgLine
    Write-HyLog "run $(Split-Path $Script -Leaf) $ArgLine"
    $p = Start-Process -FilePath $ps -ArgumentList $al -WindowStyle Hidden -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
        try { $p.Kill() } catch { }
        Write-HyLog "timeout $(Split-Path $Script -Leaf) after $TimeoutSec s (killed)"
        return -1
    }
    Write-HyLog "exit $(Split-Path $Script -Leaf) = $($p.ExitCode)"
    [int]$p.ExitCode
}

# สรุปของ proxyware-remove อยู่ใน case-timeline.log (ส่วน summary เป็น ASCII ; stdout เป็นภาษาไทย อ่านผ่าน codepage ไม่ได้)
function Get-PxRemoveSummary([string]$CaseDir) {
    $tl = Join-Path $CaseDir 'case-timeline.log'
    if (-not (Test-Path -LiteralPath $tl)) { return 'no-timeline' }
    $l = @(Get-Content -LiteralPath $tl -Encoding UTF8 | Where-Object { $_ -match 'pxremove-APPLY' }) | Select-Object -Last 1
    if ("$l" -match '(done=\d+) (fail=\d+)') { return "$($Matches[1]) $($Matches[2])" }
    'no-summary'
}

function Invoke-Proxyware {
    if ($script:AgentId -notin $ProxywareAgents) { return }
    $last = Get-State 'ProxywareClean'
    if ($last -and ($Today - [datetime]::ParseExact($last, 'yyyy-MM-dd', $Inv)).TotalDays -lt $PxRecheckDays) {
        $script:Parts.Add("px=clean($last)"); return
    }
    if ($Check) { $script:Parts.Add('px=would-run'); return }
    $tools = Join-Path $StateDir 'pxtools'
    $case = Join-Path $StateDir 'pxcase'
    if (-not (Get-PxTools $tools)) { Add-HyWarn 'px-download'; $script:Parts.Add('px=download-failed'); return }
    $dfir = Join-Path $tools 'proxyware-dfir.ps1'
    $out = "-OutDir `"$case`""
    $v = Invoke-PxChild $dfir "-Mode Verify -WatchSeconds 0 $out" 600
    if ($v -eq 0) { Set-State 'ProxywareClean' $Today.ToString('yyyy-MM-dd', $Inv); $script:Parts.Add('px=CLEAN'); return }
    if ($v -ne 3) { Add-HyWarn "px-verify-exit$v"; $script:Parts.Add("px=verify-exit$v"); return }
    # หลักฐานก่อนลบ (sample / IoC / network) เก็บครั้งเดียว ; รอบถัดไปที่ยังเหลือคือกวาดซ้ำหลัง reboot
    if (-not (Get-State 'ProxywareTriage')) {
        $null = Invoke-PxChild $dfir "-Mode Triage -WatchSeconds 60 $out" 900
        Set-State 'ProxywareTriage' $Today.ToString('yyyy-MM-dd', $Inv)
    }
    $r = Invoke-PxChild (Join-Path $tools 'proxyware-remove.ps1') "-Apply -Unattended $out" 1800
    $sum = Get-PxRemoveSummary (Join-Path $case $env:COMPUTERNAME)
    $v2 = Invoke-PxChild $dfir "-Mode Verify -WatchSeconds 30 $out" 600
    if ($v2 -eq 0) {
        Set-State 'ProxywareClean' $Today.ToString('yyyy-MM-dd', $Inv)
        $script:Parts.Add("px=removed($sum) CLEAN")
    } else {
        # ไฟล์ถูกล็อกจนกว่าจะ reboot = ปกติ ; รอบ 10:00 หลังเปิดเครื่องใหม่กวาดซ้ำเอง
        Add-HyWarn 'px-residue'
        $script:Parts.Add("px=RESIDUE($sum) remove-exit$r verify-exit$v2")
    }
}

# ---------------------------------------------------------------- 4. actions (งานรายเครื่อง)
function Invoke-Action($A) {
    $hit = $script:AgentId -in $A.Agents -or ($A.NameMatch -and $script:AgentName -match $A.NameMatch)
    if (-not $hit -or (-not $A.Daily -and (Get-State "Act-$($A.Id)"))) { return }
    $tries = if ($A.Daily) { 0 } else { [int](Get-State "ActTry-$($A.Id)") }
    if ($tries -ge $ActMaxTries) { Add-HyWarn "act-$($A.Id)-gaveup"; return }
    if ($Check) { $script:Parts.Add("act[$($A.Id) would-run]"); return }
    $dir = Join-Path $StateDir 'actions'
    Initialize-SecureDir $dir
    $ps1 = Join-Path $dir $A.File
    if (-not (Save-PinnedFile "actions/$($A.File)" $ps1 $A.Sha)) { Add-HyWarn "act-$($A.Id)-download"; return }
    Set-State "ActTry-$($A.Id)" "$($tries + 1)"
    $res = Join-Path $dir "$($A.Id).result.txt"
    Remove-Item -LiteralPath $res -Force -ErrorAction SilentlyContinue
    $rc = Invoke-PxChild $ps1 ('-ResultPath "{0}" -BackupDir "{1}"' -f $res, $dir) 300
    $txt = if (Test-Path -LiteralPath $res) { "$(Get-Content -LiteralPath $res -TotalCount 1)" } else { 'no-result' }
    if ($rc -eq 0) { Set-State "Act-$($A.Id)" $Today.ToString('yyyy-MM-dd', $Inv) } else { Add-HyWarn "act-$($A.Id)-exit$rc" }
    Write-HyLog "action $($A.Id) exit=$rc $txt"
    $script:Parts.Add("act[$($A.Id) $txt]")
}

# ---------------------------------------------------------------- 5. enroll
# agent อ่านไฟล์นี้ตอนลงทะเบียนเท่านั้น ; ไม่อ่าน / ไม่ log / ไม่ backup เนื้อไฟล์ (ต้นฉบับอยู่ฝั่ง manager)
# เช็ค connected ก่อน: key ที่ manager ไม่รับ = agent กำลังลงทะเบียนใหม่ ลบตอนนั้นจะหลุดถาวร
function Clear-EnrollFile([string]$Dir, [int]$WaitSec = 30) {
    if (-not $Dir) {
        if (-not $script:Live -and -not $Check) { return }
        $Dir = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
    }
    $f = Join-Path $Dir 'authd.pass'
    if (-not (Test-Path -LiteralPath $f) -or -not (Get-AgentId (Join-Path $Dir 'client.keys'))) { return }
    if ($Check) { $script:Parts.Add('enroll[would-clean]'); return }
    $st = Join-Path $Dir 'wazuh-agent.state'
    $until = (Get-Date).AddSeconds($WaitSec)   # step ก่อนหน้าอาจเพิ่ง restart agent
    while (-not ($ok = [bool](Select-String -LiteralPath $st -Pattern "^status='connected'" -Quiet -ErrorAction SilentlyContinue)) -and (Get-Date) -lt $until) { Start-Sleep -Seconds 5 }
    if (-not $ok) { $script:Parts.Add('enroll[wait]'); Write-HyLog 'enroll: agent not connected, retry next run'; return }
    Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $f) { Add-HyWarn 'enroll-fail' } else { $script:Parts.Add('enroll[cleaned]'); Write-HyLog 'enroll: cleaned' }
}

# ---------------------------------------------------------------- main
function Format-Summary {
    $id = if ($script:AgentId) { $script:AgentId } else { '?' }
    $s = 'SUMMARY {0} id={1} {2}' -f $HygieneVersion.Split(' ')[0], $id, ($script:Parts -join ' ')
    if ($script:Warn.Count) { $s += ' WARN ' + ($script:Warn -join ',') }
    $s
}

# $AgentId (param) กับ $script:AgentId = ตัวแปรเดียวกัน -> จำก่อนเขียนทับ (15-17 ธ.ค. 2569 ชื่อว่างทุกเครื่อง NameMatch ไม่เคยรัน)
function Initialize-Identity {
    $isTest = [bool]$AgentId
    if (-not $isTest) { $script:AgentId = Get-AgentId }
    $script:AgentName = if ($isTest) { '' } else { Get-AgentName }
    if (-not $isTest -and -not $script:AgentName) { Add-HyWarn 'agent-name' }
}

function Invoke-Main {
    Initialize-Identity
    $script:Svc = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    Write-HyLog "start $HygieneVersion id=$script:AgentId check=$Check live=$script:Live"
    # แต่ละส่วนล้มแยกกัน: error ของส่วนหนึ่งไม่หยุดอีกส่วน ; actions มาก่อน = ผลไม่ถูกตัดท้ายการ์ด
    foreach ($a in $Actions) {
        try { Invoke-Action $a } catch { Add-HyWarn "act-$($a.Id)-error"; Write-HyLog "action $($a.Id) error: $($_.Exception.Message)" }
    }
    try { Clear-EnrollFile } catch { Add-HyWarn 'enroll-error'; Write-HyLog "enroll error: $($_.Exception.Message)" }
    foreach ($b in $Browsers) {
        try { Invoke-Browser $b } catch { Add-HyWarn "$($b.Name)-error"; Write-HyLog "$($b.Name) error: $($_.Exception.Message)" }
    }
    try { Invoke-Wu } catch { Add-HyWarn 'wu-error'; Write-HyLog "wu error: $($_.Exception.Message)" }
    try { Invoke-Proxyware } catch { Add-HyWarn 'px-error'; Write-HyLog "px error: $($_.Exception.Message)" }
    $s = Format-Summary
    Write-HyLog $s
    $s
}

# dot-source (test) = โหลดฟังก์ชันอย่างเดียว
if ($MyInvocation.InvocationName -eq '.') { return }
try {
    Invoke-Main
    exit 0
} catch {
    'FAIL ' + $_.Exception.Message
    exit 100
}
# EOF-SENTINEL-SSJMUK
