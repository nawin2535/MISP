"""test cidr_keys.py + export_misp_to_wazuh.format_wazuh_entry + pipeline ของ misp_to_wazuh.sh -> PASS/FAIL
รัน: python -X utf8 wazuh/script-export-ioc/test_cidr_keys.py   (ไม่ต้องมี pymisp / ไม่ต่อ MISP)
lookup จำลองตาม Wazuh v4.14 src/analysisd/lists_list.c OS_DBSeachKeyAddress: หา IP เต็มก่อน แล้วตัดท้ายทีละตัวอักษร
เทียบเฉพาะ prefix ที่ลงท้ายด้วย "."
"""
import os
import re
import subprocess
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from cidr_keys import wazuh_keys  # noqa: E402

fails = 0


def check(cond, msg, got=None):
    global fails
    print(("PASS  " if cond else "FAIL  ") + msg + ("" if cond or got is None else "  got=%r" % (got,)))
    fails += not cond


def wazuh_match(ip, keys):
    keys = set(keys)
    if ip in keys:
        return True
    k = ip
    while k:
        if k.endswith(".") and k in keys:
            return True
        k = k[:-1]
    return False


# --- รูป key ---
check(wazuh_keys("193.37.32.0/24") == ["193.37.32."], "/24 -> prefix 1 key", wazuh_keys("193.37.32.0/24"))
check(wazuh_keys("10.20.0.0/16") == ["10.20."], "/16 -> prefix", wazuh_keys("10.20.0.0/16"))
check(wazuh_keys("45.0.0.0/8") == ["45."], "/8 -> prefix", wazuh_keys("45.0.0.0/8"))
check(wazuh_keys("1.2.3.4/32") == ["1.2.3.4"], "/32 -> IP เดี่ยว", wazuh_keys("1.2.3.4/32"))
k30 = wazuh_keys("1.2.3.8/30")
check(k30 == ["1.2.3.8", "1.2.3.9", "1.2.3.10", "1.2.3.11"], "/30 -> 4 IP", k30)
check(len(wazuh_keys("1.2.3.0/25")) == 128, "/25 -> 128 IP")
k22 = wazuh_keys("5.6.4.0/22")
check(k22 == ["5.6.4.", "5.6.5.", "5.6.6.", "5.6.7."], "/22 -> 4 prefix /24", k22)
check(len(wazuh_keys("7.0.0.0/9")) == 128, "/9 -> 128 prefix /16")
check(wazuh_keys("193.37.32.7/24") == ["193.37.32."], "ค่าไม่ align (host bit) ยังได้ /24 ที่ถูก")
check(wazuh_keys("4.0.0.0/7") == [], "สั้นกว่า /8 = ข้าม")
check(wazuh_keys("2001:db8::/32") == [], "CIDR IPv6 = ข้าม")
check(wazuh_keys("2001:db8::1") == ["2001:db8::1"], "IPv6 เดี่ยวคงเดิม")
check(wazuh_keys("8.8.8.8") == ["8.8.8.8"], "IP เดี่ยวคงเดิม")
check(wazuh_keys("garbage/xx") == [], "ค่าเสีย = ข้าม")
check(wazuh_keys("") == [], "ค่าว่าง = ข้าม")

# --- พฤติกรรม lookup ของ Wazuh ---
keys = wazuh_keys("193.37.32.0/24")
check(wazuh_match("193.37.32.5", keys), "193.37.32.5 match key จาก /24")
check(not wazuh_match("193.37.33.5", keys), "193.37.33.5 ไม่ match")
check(not wazuh_match("193.37.3.5", keys), "193.37.3.5 ไม่ match (ไม่ใช่ prefix string ลอย)")
check(not wazuh_match("193.37.32.5", ["193.37.32.0/24"]), "ยืนยันปัญหาเดิม: key /24 ดิบไม่ match")
check(wazuh_match("5.6.7.200", k22) and not wazuh_match("5.6.8.1", k22), "/22 ครอบ 5.6.7.x ไม่เกิน 5.6.8.x")

# --- export_misp_to_wazuh.format_wazuh_entry (stub pymisp / dotenv / urllib3) ---
for name in ("pymisp", "dotenv", "urllib3"):
    m = types.ModuleType(name)
    m.PyMISP = object
    m.load_dotenv = lambda *a, **k: None
    m.disable_warnings = lambda *a, **k: None
    m.exceptions = types.SimpleNamespace(InsecureRequestWarning=Warning)
    sys.modules.setdefault(name, m)
import export_misp_to_wazuh as ex  # noqa: E402

f = ex.format_wazuh_entry
check(f({"value": "193.37.32.0/24", "event_id": "1917", "type": "ip-dst"}) == ["193.37.32.:Event_1917"], "export: ip-dst /24")
check(f({"value": "1.2.3.4|443", "event_id": "9", "type": "ip-dst|port"}) == ["1.2.3.4:Event_9"], "export: ip|port ตัด port")
check(f({"value": "2001:db8::1", "event_id": "9", "type": "ip-src"}) == ['"2001:db8::1":Event_9'], "export: IPv6 quote")
check(f({"value": "evil.example", "event_id": "9", "type": "domain"}) == ["evil.example:Event_9"], "export: domain ไม่ผ่าน cidr")
check(f({"value": "", "event_id": "9", "type": "ip-dst"}) == [], "export: ค่าว่าง")
check(f({"value": "4.0.0.0/7", "event_id": "9", "type": "ip-dst"}) == [], "export: CIDR กว้างเกิน = ข้าม")
H = "a" * 64
check(f({"value": "socks.py|" + H, "event_id": "1857", "type": "filename|sha256"}) == [H + ":Event_1857"],
      "export: filename|sha256 -> hash อย่างเดียว")
check(f({"value": H, "event_id": "1", "type": "sha256"}) == [H + ":Event_1"], "export: sha256 เดิมไม่เปลี่ยน")
# แยก spec ด้วย bash จริง (6 ธ.ค. 69: ช่องว่างระหว่าง spec หาย -> sha256 กลืน domain, test substring ผ่านแต่ deploy แล้วพัง)
WANT = ["sha256:sha256,filename|sha256", "domain:domain,hostname", "ip-dst:ip-dst,ip-dst|port", "ip-src:ip-src,ip-src|port"]
bash_ = r"C:\Program Files\Git\bin\bash.exe" if os.name == "nt" else "bash"
for name in ("refresh.sh", "refresh.sh.example"):
    path = os.path.join(HERE, "..", "misp-webhook", name)
    if not os.path.exists(path):
        check(name.endswith(".example") is False, "%s: ไม่มีไฟล์ (gitignore) - ข้าม" % name)
        continue
    line = [ln for ln in open(path, encoding="utf-8").read().splitlines() if ln.startswith("for spec in ")]
    got = subprocess.run([bash_, "-c", line[0] + ' echo "$spec"; done'], capture_output=True, text=True).stdout.split("\n")[:-1] if line else []
    check(got == WANT, "%s: spec แยกได้ 4 list ตรงตัว (sha256 ดึง filename|sha256)" % name, got)

# --- pipeline ของ misp_to_wazuh.sh (ดึง sed/python/awk จากไฟล์จริง) ---
sh = open(os.path.join(HERE, "misp_to_wazuh.sh"), encoding="utf-8").read()
awk = re.search(r"\| awk '([^']+)'", sh)
check(awk is not None and "cidr_keys.py" in sh, "sh: เรียก cidr_keys.py + มี awk")
bash = r"C:\Program Files\Git\bin\bash.exe" if os.name == "nt" else "bash"
if awk and os.path.exists(bash) or os.name != "nt":
    py = sys.executable.replace("\\", "/")
    cmd = ("sed 's/|[0-9][0-9]*$//' | \"%s\" \"%s/cidr_keys.py\" 2>/dev/null | awk '%s' | sort -u"
           % (py, HERE.replace("\\", "/"), awk.group(1)))
    inp = "193.37.32.0/24\n1.2.3.4|80\n8.8.8.8\n2001:db8::1\n4.0.0.0/7\n5.6.4.0/23\n"
    out = subprocess.run([bash, "-c", cmd], input=inp, capture_output=True, text=True).stdout.split()
    want = sorted(["193.37.32.:", "1.2.3.4:", "8.8.8.8:", "5.6.4.:", "5.6.5.:"])
    check(out == want, "sh pipeline: CIDR -> prefix, IPv6/กว้างเกินถูกทิ้ง", out)

print("SUMMARY", "PASS" if not fails else "FAIL (%d)" % fails)
sys.exit(1 if fails else 0)
