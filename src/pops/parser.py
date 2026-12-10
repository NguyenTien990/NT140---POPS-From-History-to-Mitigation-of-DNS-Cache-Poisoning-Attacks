"""Đọc PCAP offline thành danh sách DnsEvent (scapy 2.8: các phần DNS là list)."""
import struct
from typing import List, Optional, Tuple

from scapy.layers.dns import DNS, dnstypes
from scapy.layers.inet import IP, UDP
from scapy.utils import rdpcap

from pops.types import DnsEvent, Record


def norm(name) -> str:
    if isinstance(name, bytes):
        name = name.decode("ascii", "ignore")
    return name.lower().rstrip(".")


def read_qname(buf: bytes, off: int) -> Tuple[str, int]:
    """Đọc tên không nén tại buf[off:], trả (tên, offset kế tiếp); lỗi thì ValueError."""
    labels = []
    while True:
        if off >= len(buf):
            raise ValueError("question vượt quá gói")
        ln = buf[off]
        if ln & 0xC0:
            raise ValueError("con trỏ nén trong question")
        off += 1
        if ln == 0:
            return b".".join(labels).decode("ascii", "ignore").lower(), off
        if off + ln > len(buf):
            raise ValueError("nhãn vượt quá gói")
        labels.append(buf[off:off + ln])
        off += ln


def _first_fragment(raw: bytes):
    """Mảnh đầu không parse được bằng scapy DNS nên đọc header bằng struct.
    [GIẢ ĐỊNH] Trường nào không đọc được thì để None."""
    buf = raw[(raw[0] & 0x0F) * 4:]
    dport = txid = qname = None
    if len(buf) >= 8:
        dport = struct.unpack("!H", buf[2:4])[0]
    dns = buf[8:]
    if len(dns) >= 12:
        txid, _, qdcount = struct.unpack("!HHH", dns[:6])
        if qdcount:
            try:
                qname = read_qname(dns, 12)[0]
            except ValueError:
                pass
    return qname, txid, dport


def event_from_packet(pkt_id: int, pkt) -> Optional[DnsEvent]:
    """None nếu không phải response DNS/UDP IPv4 từ cổng 53, hoặc gói hỏng."""
    if not pkt.haslayer(IP):
        return None
    ip = pkt[IP]
    if ip.version != 4 or ip.proto != 17:
        return None
    try:
        raw, ts, off, mf = bytes(ip), float(pkt.time), int(ip.frag), bool(ip.flags.MF)
        if off > 0:
            return DnsEvent(pkt_id, ts, off, mf, None, None, None, [], raw)
        if mf:
            return DnsEvent(pkt_id, ts, 0, True, *_first_fragment(raw), [], raw)
        if not (pkt.haslayer(UDP) and pkt.haslayer(DNS)):
            return None
        udp, dns = pkt[UDP], pkt[DNS]
        if udp.sport != 53 or dns.qr != 1:
            return None
        qname = norm(dns.qd[0].qname) if dns.qd else None
        records = [Record(section, norm(rr.rrname), dnstypes.get(rr.type, str(rr.type)))
                   for section, rrs, n in (("answer", dns.an, dns.ancount),
                                           ("authority", dns.ns, dns.nscount),
                                           ("additional", dns.ar, dns.arcount))
                   for rr in rrs[:n]]
        return DnsEvent(pkt_id, ts, 0, False, qname, dns.id, udp.dport, records, raw)
    except Exception:
        return None


def read_pcap(path) -> List[DnsEvent]:
    """Gói bị bỏ qua không có event, nhưng vẫn chiếm một pkt_id."""
    events = (event_from_packet(i, pkt) for i, pkt in enumerate(rdpcap(str(path))))
    return [ev for ev in events if ev is not None]
