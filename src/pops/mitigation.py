"""Dựng gói TRUNCATE: TC=1, AN=NS=AR=0, chỉ giữ Question."""
import socket
import struct

from scapy.layers.inet import IP, UDP
from scapy.packet import Raw

from pops.parser import read_qname

TC_BIT = 0x0200


def truncate(raw: bytes) -> bytes:
    """Trả gói mới, không sửa raw; question hỏng thì ValueError."""
    ihl = (raw[0] & 0x0F) * 4
    sport, dport = struct.unpack("!HH", raw[ihl:ihl + 4])
    dns = raw[ihl + 8:]
    if len(dns) < 12:
        raise ValueError("thiếu DNS header")
    hdr = bytearray(dns[:12])
    flags, qdcount = struct.unpack("!HH", hdr[2:6])
    struct.pack_into("!H", hdr, 2, flags | TC_BIT)
    struct.pack_into("!HHH", hdr, 6, 0, 0, 0)

    off = 12
    for _ in range(qdcount):
        off = read_qname(dns, off)[1] + 4      # + QTYPE, QCLASS
        if off > len(dns):
            raise ValueError("question vượt quá gói")

    # flags=0, frag=0: mảnh đầu cũng thành gói nguyên vẹn (bỏ MF)
    pkt = (IP(src=socket.inet_ntoa(raw[12:16]), dst=socket.inet_ntoa(raw[16:20]),
              ttl=raw[8], id=struct.unpack("!H", raw[4:6])[0], flags=0, frag=0)
           / UDP(sport=sport, dport=dport) / Raw(load=bytes(hdr) + dns[12:off]))
    return bytes(pkt)   # scapy tính lại length và checksum
