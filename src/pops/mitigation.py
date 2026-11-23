"""Mitigation: tạo bản TRUNCATE (TC=1, xóa Answer/Authority/Additional) từ gói gốc (đặc tả: 01 mục 3, prompt BƯỚC 3)."""
import socket
import struct

from scapy.layers.inet import IP, UDP
from scapy.packet import Raw

TC_BIT = 0x0200


def _copy_question(dns: bytes, off: int, qdcount: int) -> bytes:
    """Chép nguyên question (tên + QTYPE/QCLASS). Gặp con trỏ nén → ValueError."""
    start = off
    for _ in range(qdcount):
        while True:
            if off >= len(dns):
                raise ValueError("question vượt quá gói")
            ln = dns[off]
            if ln & 0xC0:
                raise ValueError("con trỏ nén trong question")
            off += 1
            if ln == 0:
                break
            off += ln
            if off > len(dns):
                raise ValueError("nhãn vượt quá gói")
        off += 4   # QTYPE + QCLASS
        if off > len(dns):
            raise ValueError("question vượt quá gói")
    return dns[start:off]


def truncate(raw: bytes) -> bytes:
    """Dựng gói TRUNCATE từ gói gốc (IPv4/UDP, gói nguyên hoặc mảnh đầu). Không sửa raw."""
    ihl = (raw[0] & 0x0F) * 4
    ip_id = struct.unpack("!H", raw[4:6])[0]
    ttl = raw[8]
    src = socket.inet_ntoa(raw[12:16])
    dst = socket.inet_ntoa(raw[16:20])
    sport, dport = struct.unpack("!HH", raw[ihl:ihl + 4])

    dns = raw[ihl + 8:]
    if len(dns) < 12:
        raise ValueError("thiếu DNS header")
    hdr = bytearray(dns[:12])
    flags = struct.unpack("!H", hdr[2:4])[0] | TC_BIT
    struct.pack_into("!H", hdr, 2, flags)
    qdcount = struct.unpack("!H", hdr[4:6])[0]
    struct.pack_into("!HHH", hdr, 6, 0, 0, 0)   # ANCOUNT, NSCOUNT, ARCOUNT = 0
    question = _copy_question(dns, 12, qdcount)

    new_dns = bytes(hdr) + question
    pkt = IP(src=src, dst=dst, ttl=ttl, id=ip_id, flags=0, frag=0) \
        / UDP(sport=sport, dport=dport) / Raw(load=new_dns)
    return bytes(pkt)   # scapy tự tính length và checksum
