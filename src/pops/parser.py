"""Đọc PCAP offline và chuyển từng gói thành DnsEvent (đặc tả: 01 mục 7, prompt BƯỚC 3)."""
import struct
from typing import Iterator, List, Optional, Tuple

from scapy.layers.dns import DNS, dnstypes
from scapy.layers.inet import IP, UDP
from scapy.utils import rdpcap

from pops.types import DnsEvent, Record

PROTO_UDP = 17
DNS_PORT = 53


def _norm(name) -> str:
    if isinstance(name, bytes):
        name = name.decode("ascii", "ignore")
    return name.lower().rstrip(".")


def _iter_rr(field, count):
    # Scapy các phiên bản khác nhau lưu an/ns/ar dạng list hoặc dạng chuỗi lồng.
    if field is None or count == 0:
        return []
    if isinstance(field, list):
        return field[:count]
    out, rr = [], field
    while rr is not None and len(out) < count and hasattr(rr, "rrname"):
        out.append(rr)
        rr = rr.payload if rr.payload.__class__.__name__.startswith("DNS") else None
    return out


def _read_qname(buf: bytes, off: int) -> Tuple[str, int]:
    """Đọc tên miền không nén tại buf[off:]; trả (tên đã chuẩn hoá, offset kế tiếp)."""
    labels = []
    while True:
        if off >= len(buf):
            raise ValueError("qname vượt quá buffer")
        ln = buf[off]
        if ln & 0xC0:
            raise ValueError("con trỏ nén trong question")
        off += 1
        if ln == 0:
            break
        if off + ln > len(buf):
            raise ValueError("nhãn vượt quá buffer")
        labels.append(buf[off:off + ln])
        off += ln
    name = b".".join(labels).decode("ascii", "ignore").lower()
    return name, off


def _parse_first_fragment(raw: bytes, ihl: int):
    """Mảnh đầu: tự đọc UDP header (8 byte) và DNS header (12 byte), không dùng scapy DNS.
    [GIẢ ĐỊNH] Nếu phần DNS bị thiếu hoặc question không đọc được thì trả None cho trường đó,
    gói vẫn được emit để Rℓ2 vẫn kiểm tra được."""
    buf = raw[ihl:]
    dport = txid = qname = None
    if len(buf) >= 8:
        dport = struct.unpack("!H", buf[2:4])[0]
    dns = buf[8:]
    if len(dns) >= 12:
        txid = struct.unpack("!H", dns[0:2])[0]
        qdcount = struct.unpack("!H", dns[4:6])[0]
        if qdcount >= 1:
            try:
                qname, _ = _read_qname(dns, 12)
            except ValueError:
                qname = None
    return qname, txid, dport


def _event(pkt_id: int, pkt) -> Optional[DnsEvent]:
    """Trả DnsEvent, hoặc None nếu gói bị bỏ qua (không phải IPv4/UDP, không phải response, lỗi parse)."""
    if not pkt.haslayer(IP):
        return None
    ip = pkt[IP]
    if ip.version != 4 or ip.proto != PROTO_UDP:
        return None
    try:
        raw = bytes(ip)
        ts = float(pkt.time)
        frag_offset = int(ip.frag)
        mf = bool(ip.flags.MF)

        if frag_offset > 0:   # mảnh sau: không có UDP/DNS header
            return DnsEvent(pkt_id, ts, frag_offset, mf, None, None, None, [], raw)

        if mf:                # mảnh đầu (offset 0, MF=1)
            ihl = (raw[0] & 0x0F) * 4
            qname, txid, dport = _parse_first_fragment(raw, ihl)
            return DnsEvent(pkt_id, ts, 0, True, qname, txid, dport, [], raw)

        # Gói không phân mảnh: chỉ nhận response UDP từ port 53.
        if not (pkt.haslayer(UDP) and pkt.haslayer(DNS)):
            return None
        udp, dns = pkt[UDP], pkt[DNS]
        if udp.sport != DNS_PORT or dns.qr != 1:
            return None
        qd = dns.qd   # scapy: qd có thể là list (2.8+) hoặc một DNSQR (phiên bản cũ)
        q = (qd[0] if qd else None) if isinstance(qd, list) else qd
        qname = _norm(q.qname) if q is not None else None
        records: List[Record] = []
        for section, field, count in (
            ("answer", dns.an, dns.ancount),
            ("authority", dns.ns, dns.nscount),
            ("additional", dns.ar, dns.arcount),
        ):
            for rr in _iter_rr(field, count):
                records.append(Record(section, _norm(rr.rrname),
                                      dnstypes.get(rr.type, str(rr.type))))
        return DnsEvent(pkt_id, ts, 0, False, qname, dns.id, udp.dport, records, raw)
    except Exception:
        return None   # lỗi parse: bỏ qua, không làm dừng chương trình


def read_pcap_with_stats(path) -> Tuple[List[DnsEvent], int]:
    """Trả (danh sách DnsEvent, số gói bị bỏ qua). pkt_id là vị trí gói trong file, tính cả gói bỏ qua."""
    events: List[DnsEvent] = []
    n_skipped = 0
    for pkt_id, pkt in enumerate(rdpcap(str(path))):
        ev = _event(pkt_id, pkt)
        if ev is None:
            n_skipped += 1
        else:
            events.append(ev)
    return events, n_skipped


def read_pcap(path) -> Iterator[DnsEvent]:
    events, _ = read_pcap_with_stats(path)
    return iter(events)
