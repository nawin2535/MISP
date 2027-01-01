<#
บล็อกส่วนขยาย browser ที่เป็นมัลแวร์ด้วยนโยบายของ Edge / Chrome (ทั้งเครื่อง ทุกผู้ใช้) ; browser ปิดและถอดให้เอง แม้ sync ดึงกลับมา
ผล 1 บรรทัด ASCII: <dry|fix|undo> edge=+<เพิ่ม>/<รวมของเรา> chrome=+<เพิ่ม>/<รวมของเรา>
ผลข้างเคียงที่ผู้ใช้เห็น: หน้า settings ขึ้น "จัดการโดยองค์กรของคุณ" ; ส่วนขยายอื่นใช้ได้ตามเดิม
ไม่แตะค่าที่มีอยู่ก่อน: เพิ่มเลขลำดับต่อท้าย ; จดเลขที่เราเพิ่มใน BackupDir เพื่อ undo เฉพาะของเรา
#>
param([string]$ResultPath, [string]$BackupDir, [string]$Policy = 'HKLM:\SOFTWARE\Policies')
$ErrorActionPreference = 'Stop'
# '' = dry-run ; 'fix' ; 'undo' (เปลี่ยนหลัง user อนุมัติ แล้วค่อย pin SHA256 ใน $Actions)
$Mode = 'fix'
# StegoAd 120 ID จากรายงาน Microsoft Edge Security ข้อ 11.1 ; cmedhi... (Island: เสี่ยงสูง ยังไม่ยืนยันว่าเป็นมัลแวร์) และ adware ไม่ใส่ รอ user ตัดสิน
# 3 ตัวท้าย = ชุด FileCR (WebCRX, CRX Emulator, CRXLauncher) เคส 2026-12-24-filecr-crx-launcher
$Ids = @'
adnahjjfjjemdiefpobclponnhkijnmo aekfeebhjlmielppjlhebapokdkelion afakckepbbffmnoghgpfnnebijeahjcb ajbkmeegjnmaggkhmibgckapjkohajim
ajnjfpjimckjhfcpkaldennpdjglmeml akfklmfpgmkkhiiolnfbhalkeccjnmeb aljmdjbcbkanlhnmcdjbefaomgbekhno amemnenomfejhfmfiheekmbcigfkolel
amfboegfahhedgehddflgcfbdaapllfj aooacabidfijofopjaeligonlfobjcjb badiigfpcpfckbhmpmkhokagppaadkim bbofakpgfmlfjpjcahodgpbddocpibge
beemogkfhphmjghmkghdaggidgohohee bemebcpaekkmffjjbdakpipemmmlgchb bmmchpeggdipgcobjbkcjiifgjdaodng bpdanoaacmebjgfjdmekfcfgmnaoekim
bpjnmlookdfciblphehedlcbpmignahe cbopgngpbfeoecnbebghbbhmdadmllce celdediiemogjpfcjocdbildilkccepl cfilkckedhoniijcpjfgihelgepflpni
cgjomicbgmoadggnjbdiafpjlodmafkp cgoigjefilgfmcjnnendlpdaonlfoncf cjjcndlebdepeddfopnhpifmbfecocfh
dbhdfkiddhdhmcikjdgblfjbenjfjlfh dbhgpbaaedlknnnochmkjfacnfnakkfa dcelinkcepeidliddjhapgjokheoldjb dckihkcdmjmlkndgmmgplpcnkmdpangb
dgmpkflgbcbpjgniahjegbpelmofbgnn dhnibdhcanplpdkcljgmfhbipehkgdkk dokiamnhbobapjfhhhcjlfplabeofamp eblienbdkbgiigaebhmljbedkafiobkj
edohfgmjmdnibeihfcajfclmhapjkooa egbkgelnkodaldbpkgjmhcekjakkcpnk eindenipbnkpeofhpjjimphfchmjoohe eklcgjodcnhhcghpbhehhbnmjncbopcg
elecjoakfjcmjoppfconlfgfemjcaoea elljfaejhdaplocgcejlhfemgimbmcdp engcfdjknekakgpjkhdobneidcpfbfgm eopjamlpanhfkcbnoeofcnmdfdiogfgl
fbobegkkdmmcnmoplkgdmfhdlkjfelnb fcoongackakfdmiincikmjgkedcgjkdp fdjpommjpahieenehallhicdhponhacm ffedaeoanbhgmanhhecfjodpopcjnhkc
fgbfcndckldbjifhjgijpjmnpekkelkb fhhinoefbjlmhakpjohnpabdobgmphli fhkijdlfjnpimenfpnegkecbbijmoipm fifeankddgioinbcchlokclbcgjlopjj
fkkoeecbjckjpnmenebojblcljjgbpoj flcgalphjnojjefjnnimnejbkkefbjgo fljmegmgjebjdionedkjfgffikhnmcgg flmkfmdmcaepdaoedepihfkhmgopiago
fmchencccolmmgjmaahfhpglemdcjfll gclhifbbggfamoojmienffegbmmfnfll gggjlnkbmgmjboipaegjmjmehmcekamo glgbgppjjkldoifgpbhbpbkbcdjpgpfj
gmaoimcaoimgmomockloieoifjocpkmf gmciomcaholgmklbfangdjkneihfkddd gnbnbmnldhfoplgjojhepikgjanaplle hcmfdagipflbaagmcnhnhabkmjkopcke
hecicojipmfmablnbhknedademofbbpk hffpfdhdjpbnaddaidajedimmpckekkl higdalghhdbfffdjdiaenminajlmmldb hlkenllnegiplhjhpobgangolfkjcgab
hmjdegfgppjddmmojloflajkelegnjdp hnggnhinapdcjocbciajaffnofecfale hninibdhkeepfndhcdknlijeapngbgdp hnleilhpfbdofpdnnpjggafhncienakg
iaehhmhmdidpkfmddiodkloefndpggcj ibfjnghdeenopfkpbmnkablkfejnlnif ibjjllhemkfgfbkgohldepcdgiigpdkb ielbkcjohpgmjhoiadncabphkglejgih
ijgobfhjjipoljjcejmafocdnfnloflm ikfdcmchafnmklcndfegdlefcfoaggni imcbcfmohachfahkbgijokokjpfmoogb imiheoejheaebigkjaeilfmekiikjdbd
inelenlaldjofeekhjinpjkacjokagke jbmkcmhocoddcokjkahpcchanlmiffhg jebcdimkcimkafekgbgbhookdajcoeib jecnjeedhbokmpckobjbgieglfjcomek
jgngkchljnldpnjimaboboomjmpfpoie jgphopeamnghlcekffldkpnbhmiadnbc jhahljcmjemimhchigiaigklabnpodgo jihipmfmicjjpbpmoceapfjmigmemfam
jjdfciihihcpgfgmoonfpgglbgclpfai jnakfjmfmjmfpmdnghedafdphdanbjkh johcbgkljdbebbloakcollpmigpigkpd kakgeonhimhojdncehlopejkfaapboeo
kemjiblbeciejjlgobbkffbpnceieefh kikacehfccglblphddbifmiaeiglfdfi klmfgbnlbfgpdenpdddpdfigmnkmchil kmiahfbflcnmlobepelpgkmolhodmiek
lfdoadipcejhmpcpfkgkdionjlnfempa lkmeakjjodlkhbikbpdoeicfodaklkna lplondnihmdhjokafldkcfnjclkhigpm maiackahflfnegibhinjhpbgeoldeklb
mdjeohcdegpfoppocljbccpognjlkjke mebgpfbaibhepnkljpimlijicgkbangk mimmainmmkddahakleojidjaimaofndp mjofmhcbolkekhebpccldlbdamnfjefc
mlgefgipndlgdfjfgnjfheigkagjieea ncbpkjcnklnbnkjpcamhhoedlkljeolo nepdfkaidpemglngbgpnmmhnleiekpin nfincgjfplibcdcncfkeehldffppnlnp
ngeoikidkjbegoifbnmfimacmbilfcgi nhfohdhgahjpmniccbgflilignkcnmai nhjdhmbdahdidccpobobccagmmijndmp nipggfgilmoiofmnkbeabghbcaohmjih
nlapjaaepfeadiecaipnacimidfjginj nmhdjlflloeeahacgomilnhmpfnhlpkn nphphgkcccnlmdiihcedabnhfacfmojk obocpangfamkffjllmcfnieeoacoheda
oejbpnadmkdiofacgknaaagbmmonhgpb oiolhdeinoaidggfcpebifcbedppbgog okmfpehbgckbneedidbladdaiekikcdo olcibgopfmndlnghnmogcgdhdffdbicg
onlofoccaenllpjmalbnilfacjmcfhfk pdnjhppcgkdbjolbeplcabkcfmpnbjmh pgcamkdibinodcpkhenjmofbfobpebpn pjhoiegecdlpaohfffpajaldpbilngog
pohfogacehhgefhgmcmnojflfakllkal
ddgilliopjknmglnpkegbjpoilgachlm bekkpoinfafbjglppgdobfdeckghdhlo kiilhncajadbgbmdbdcopdpnmdhlbdle
'@ -split '\s+' | Where-Object { $_ -match '^[a-p]{32}$' }
$Keys = [ordered]@{ edge = "$Policy\Microsoft\Edge\ExtensionInstallBlocklist"; chrome = "$Policy\Google\Chrome\ExtensionInstallBlocklist" }

try {
    $out = New-Object System.Collections.Generic.List[string]
    $out.Add($(if ($Mode) { $Mode } else { 'dry' }))
    $bad = 0
    foreach ($b in $Keys.Keys) {
        $k = $Keys[$b]; $log = Join-Path $BackupDir "ext-block-$b.txt"
        if ($Mode -eq 'undo') {
            $n = 0
            if ((Test-Path -LiteralPath $log) -and (Test-Path -LiteralPath $k)) {
                foreach ($line in @(Get-Content -LiteralPath $log)) {
                    $name, $id = $line -split '='
                    # ลบเฉพาะช่องที่ยังเป็นค่าที่เราใส่
                    if ((Get-ItemProperty -LiteralPath $k).$name -eq $id) { Remove-ItemProperty -LiteralPath $k -Name $name; $n++ }
                }
            }
            $out.Add("$b=-$n"); continue
        }
        $have = @{}; $max = 0
        if (Test-Path -LiteralPath $k) {
            $item = Get-Item -LiteralPath $k
            foreach ($n in $item.GetValueNames()) {
                $have["$($item.GetValue($n))"] = 1
                if ($n -match '^\d+$' -and [int]$n -gt $max) { $max = [int]$n }
            }
        }
        $todo = @($Ids | Where-Object { -not $have.ContainsKey($_) })
        if ($Mode -eq 'fix' -and $todo.Count) {
            if (-not (Test-Path -LiteralPath $k)) { $null = New-Item -Path $k -Force }
            foreach ($id in $todo) {
                $max++
                Add-Content -LiteralPath $log -Encoding ascii -Value "$max=$id"
                $null = New-ItemProperty -LiteralPath $k -Name "$max" -Value $id -PropertyType String -Force
            }
            $item = Get-Item -LiteralPath $k
            $now = @($item.GetValueNames() | ForEach-Object { "$($item.GetValue($_))" })
            if (@($Ids | Where-Object { $_ -notin $now }).Count) { $bad++ }
        }
        $out.Add("$b=+$($todo.Count)/$($Ids.Count)")
    }
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value ($out -join ' ')
    if ($bad) { exit 2 }
    exit 0
} catch {
    Set-Content -LiteralPath $ResultPath -Encoding ascii -Value "error line $($_.InvocationInfo.ScriptLineNumber)"
    exit 1
}
