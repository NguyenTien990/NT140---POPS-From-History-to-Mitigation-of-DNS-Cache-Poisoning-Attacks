"""Rℓ3 v2: bailiwick theo ranh giới nhãn, có ngoại lệ glue có NS hợp lệ."""
from typing import Optional, Set, Tuple

from scapy.layers.dns import DNS
from scapy.layers.inet import IP

from pops.parser import norm
from pops.types import Action, DnsEvent, Verdict


def within(domain: str, origin: str) -> bool:
    """Như EndsWith nhưng phải trùng ranh giới nhãn: evilexample.com không thuộc example.com."""
    return domain == origin or domain.endswith("." + origin)


def _ns_pairs(ev: DnsEvent) -> Set[Tuple[str, str]]:
    """(zone, tên đích) của các NS ở authority, đọc lại từ ev.raw; lỗi thì tập rỗng."""
    try:
        dns = IP(ev.raw)[DNS]
        return {(norm(rr.rrname), norm(rr.rdata)) for rr in dns.ns[:dns.nscount] if rr.type == 2}
    except Exception:
        return set()


def _glue_ok(name: str, ns_pairs: Set[Tuple[str, str]]) -> bool:
    """Glue hợp lệ: là đích của một NS và nằm trong zone của NS đó.
    [GIẢ ĐỊNH] zone phải có >= 2 nhãn (sai với com.vn, co.uk)."""
    return any(name == target and within(name, zone) and "." in zone for zone, target in ns_pairs)


def check(ev: DnsEvent) -> Optional[Verdict]:
    if ev.qname is None:
        return None
    ns_pairs = None
    for rec in ev.records:
        if rec.section == "authority":
            ok = within(ev.qname, rec.name)
        elif rec.section == "additional" and rec.rtype in ("A", "AAAA"):
            if ns_pairs is None:
                ns_pairs = _ns_pairs(ev)
            ok = _glue_ok(rec.name, ns_pairs) or within(rec.name, ev.qname)
        else:
            ok = within(rec.name, ev.qname)
        if not ok:
            return Verdict(Action.TRUNCATE, "R3", f"{rec.section} {rec.name} out of bailiwick")
    return None
