#!/usr/bin/env python3
"""แปลงค่า IP / CIDR จาก MISP เป็น key ของ CDB ที่ Wazuh lookup="address_match_key" จับได้

ทำไมมี: Wazuh (analysisd/lists_list.c v4.14) หา IP เต็มก่อน แล้วตัดท้ายทีละตัวอักษร เทียบเฉพาะ prefix ที่ลงท้ายด้วย "."
(193.37.32.5 -> "193.37.32." -> "193.37." -> "193.") -> key "193.37.32.0/24" ไม่มีวัน match (พบ 6 ธ.ค. 69: event 1467 / 1862 / 1917)
กติกา: /8 /16 /24 = prefix 1 key ; ยาวกว่า /24 = IP เดี่ยว ; /17-/23, /9-/15 = แตกเป็น prefix ชั้นถัดไป (<= 128 key)
        สั้นกว่า /8 และ CIDR ของ IPv6 = ข้าม (Wazuh ไม่มีรูป key ให้ / กว้างเกิน)

ใช้แบบ module: from cidr_keys import wazuh_keys
ใช้แบบ filter (misp_to_wazuh.sh): ค่าทีละบรรทัดทาง stdin -> key ทีละบรรทัดทาง stdout ; ที่ข้ามรายงานทาง stderr
"""
import ipaddress
import sys


def wazuh_keys(value):
    """คืน list ของ key (ไม่มีส่วน :value) ; [] = ข้าม ; ค่าที่ไม่ใช่ CIDR คืนตามเดิม"""
    value = value.strip()
    if "/" not in value:
        return [value] if value else []
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return []
    if net.version != 4 or net.prefixlen < 8:
        return []
    p = net.prefixlen
    if p == 32:
        return [str(net.network_address)]
    if p > 24:
        return [str(ip) for ip in net]
    unit = 24 if p > 16 else 16 if p > 8 else 8
    octets = unit // 8
    return [".".join(str(s.network_address).split(".")[:octets]) + "." for s in net.subnets(new_prefix=unit)]


def main():
    skipped = 0
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        keys = wazuh_keys(line)
        if not keys:
            skipped += 1
            print("cidr_keys: skip %s" % line, file=sys.stderr)
        for k in keys:
            print(k)
    return 0


if __name__ == "__main__":
    sys.exit(main())
