"""Hàm dùng chung cho demo.py và check_3a.py: hỏi DNS, xóa cache, đọc log và file bắt gói."""
import json
import os
import random
import re
import socket
import struct
import subprocess
import time
from datetime import datetime

from scapy.layers.dns import DNS, DNSQR, DNSRROPT
from scapy.layers.inet import IP
from scapy.utils import PcapReader

RESOLVER = "172.30.1.53"
AUTH = "172.30.2.53"
CHILD = "172.30.2.54"
LAB = "/lab/"   # thư mục results/lab trên máy


def ask(name, qtype="A"):
    """Hỏi resolver như một client, bị TC=1 thì hỏi lại qua TCP. Trả (rcode, danh sách đáp án)."""
    query = bytes(DNS(id=random.randint(0, 65535), rd=1, qd=DNSQR(qname=name, qtype=qtype),
                      ar=DNSRROPT(rclass=4096)))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(15)
    try:
        sock.sendto(query, (RESOLVER, 53))
        reply = DNS(sock.recv(65535))
    except socket.timeout:
        return None, []
    finally:
        sock.close()

    if reply.tc:
        sock = socket.create_connection((RESOLVER, 53), timeout=15)
        sock.sendall(struct.pack("!H", len(query)) + query)
        f = sock.makefile("rb")
        size = struct.unpack("!H", f.read(2))[0]
        reply = DNS(f.read(size))
        sock.close()

    answers = []
    for rr in reply.an:
        if rr.type == 1:
            answers.append(str(rr.rdata))
        elif rr.type == 16:
            answers.append(b"".join(rr.rdata).decode())
    return reply.rcode, answers


def big_txt():
    """Đáp án TXT của big.lab.test, ghép từ các chuỗi trong file zone."""
    text = open(os.path.join(os.path.dirname(__file__), "bind", "lab.test.zone"), encoding="utf-8").read()
    return "".join(re.findall(r'"([^"]*)"', text))


def flush():
    """Xóa cache resolver để truy vấn chắc chắn đi tới authoritative."""
    subprocess.run(["rndc", "-k", "/run/rndc/rndc.key", "-s", RESOLVER, "flush"], check=True)


def read_lines(name):
    try:
        return open(LAB + name, encoding="utf-8", errors="replace").read().splitlines()
    except FileNotFoundError:
        return []


def read_packets(name):
    """Các gói IP trong file pcap, mỗi gói là một dict nhỏ."""
    packets = []
    try:
        for pkt in PcapReader(LAB + name):
            if IP not in pkt:
                continue
            ip = pkt[IP]
            p = {"src": ip.src, "ipid": ip.id, "proto": "UDP" if ip.proto == 17 else "TCP",
                 "mf": int(ip.flags.MF), "offset": ip.frag * 8, "len": ip.len}
            if ip.proto == 17 and ip.frag == 0:
                p["tc"] = bytes(ip)[ip.ihl * 4 + 8 + 2] >> 1 & 1
            packets.append(p)
    except Exception:
        pass   # file chưa có, hoặc gói cuối đang ghi dở
    return packets


def read_queries(lines):
    """Truy vấn resolver gửi tới authoritative, đọc từ querylog của BIND. Cờ có chữ T là TCP."""
    queries = []
    for line in lines:
        m = re.search(r" (\S+)#\d+ \(.*?\): query: (\S+) IN (\S+) (\S+)", line)
        if m and m.group(1) == RESOLVER:
            queries.append({"name": m.group(2).lower().rstrip("."), "tcp": "T" in m.group(4),
                            "time": datetime.strptime(line[:24], "%d-%b-%Y %H:%M:%S.%f").timestamp()})
    return queries


def mark():
    """Ghi nhớ mỗi file đang có bao nhiêu dòng/gói, để since() chỉ lấy phần mới."""
    return {
        "pops": len(read_lines("pops.jsonl")),
        "auth": len(read_lines("auth-queries.log")),
        "child": len(read_lines("child-queries.log")),
        "auth_out": len(read_packets("auth-out.pcap")),
        "pops_in": len(read_packets("pops-in.pcap")),
        "resolver_in": len(read_packets("resolver-in.pcap")),
    }


def since(m):
    return {
        "pops": [json.loads(line) for line in read_lines("pops.jsonl")[m["pops"]:]],
        "auth": read_queries(read_lines("auth-queries.log")[m["auth"]:]),
        "child": read_queries(read_lines("child-queries.log")[m["child"]:]),
        "auth_out": read_packets("auth-out.pcap")[m["auth_out"]:],
        "pops_in": read_packets("pops-in.pcap")[m["pops_in"]:],
        "resolver_in": read_packets("resolver-in.pcap")[m["resolver_in"]:],
    }


def wait_quiet(seconds=1.5):
    """Chờ tới khi POPS không nhận gói nào trong `seconds` giây, để R1 bắt đầu cửa sổ mới."""
    count = len(read_lines("pops.jsonl"))
    quiet_since = time.time()
    while time.time() - quiet_since < seconds:
        time.sleep(0.2)
        new_count = len(read_lines("pops.jsonl"))
        if new_count != count:
            count = new_count
            quiet_since = time.time()


def fmt_pkt(p):
    """Một gói trên một dòng, ví dụ "1500B MF=1 TC=0". None là gói bị hủy."""
    if p is None:
        return "(hủy)"
    text = f"{p['len']}B"
    if p["offset"]:
        text += f" off={p['offset']}"
    if p["mf"]:
        text += " MF=1"
    if "tc" in p:
        text += f" TC={p['tc']}"
    return text
