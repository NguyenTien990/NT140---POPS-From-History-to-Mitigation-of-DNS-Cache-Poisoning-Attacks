"""Rℓ3 v2 (biến thể cải tiến): kiểm tra bailiwick theo ranh giới nhãn + ngoại lệ glue.

Khác baseline (rule3.py):
1. within(d, o) = (d == o) or d.endswith("." + o) thay cho EndsWith thuần: evilexample.com không còn "nằm trong" example.com.
2. Glue: bản ghi additional A/AAAA được chấp nhận nếu tên của nó trùng đúng tên đích của một NS ở authority,
   nằm trong zone của NS đó, và zone có ít nhất 2 nhãn [GIẢ ĐỊNH].
   Tên đích của NS không có trong Record, nên đọc lại từ ev.raw bằng scapy. Đọc lỗi thì không áp dụng ngoại lệ.
"""
from typing import Optional, Set, Tuple

from scapy.layers.dns import DNS
from scapy.layers.inet import IP

from pops.parser import _iter_rr, _norm
from pops.types import Action, DnsEvent, Verdict

NS_TYPE = 2


def within(domain: str, origin: str) -> bool:
    return domain == origin or domain.endswith("." + origin)


def _ns_pairs(ev: DnsEvent) -> Set[Tuple[str, str]]:
    """(zone, tên đích) của các bản ghi NS ở authority, đọc lại từ ev.raw. Lỗi đọc → tập rỗng."""
    try:
        dns = IP(ev.raw)[DNS]
        pairs = set()
        for rr in _iter_rr(dns.ns, dns.nscount):
            if getattr(rr, "type", None) == NS_TYPE:
                pairs.add((_norm(rr.rrname), _norm(rr.rdata)))
        return pairs
    except Exception:
        return set()


def _glue_ok(rec_name: str, ns_pairs: Set[Tuple[str, str]]) -> bool:
    for zone, target in ns_pairs:
        if rec_name == target and within(rec_name, zone) and "." in zone:   # zone >= 2 nhãn
            return True
    return False


def check(ev: DnsEvent) -> Optional[Verdict]:
    if ev.qname is None:
        return None
    ns_pairs = None
    for section in ("answer", "authority", "additional"):
        for rec in ev.records:
            if rec.section != section:
                continue
            if section == "authority":
                violated = not within(ev.qname, rec.name)
            elif section == "additional" and rec.rtype in ("A", "AAAA"):
                if ns_pairs is None:
                    ns_pairs = _ns_pairs(ev)
                violated = not (_glue_ok(rec.name, ns_pairs) or within(rec.name, ev.qname))
            else:
                violated = not within(rec.name, ev.qname)
            if violated:
                return Verdict(Action.TRUNCATE, "R3", f"{rec.section} {rec.name} out of bailiwick")
    return None
