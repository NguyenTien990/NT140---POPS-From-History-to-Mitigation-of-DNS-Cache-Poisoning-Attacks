from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, UDP

from pops import rule3_v2
from pops.types import Action, DnsEvent, Record

SRV, CLI = "192.0.2.53", "198.51.100.10"


def ev(qname, records=(), ns=()):
    """ns: danh sách (zone, tên đích) đặt vào authority của gói thật (ev.raw)."""
    ns_rrs = [DNSRR(rrname=z, type="NS", rdata=t, ttl=300) for z, t in ns]
    raw = bytes(IP(src=SRV, dst=CLI) / UDP(sport=53, dport=33333) /
                DNS(id=1, qr=1, qd=[DNSQR(qname=qname)], ns=ns_rrs))
    return DnsEvent(pkt_id=0, ts=0.0, frag_offset=0, mf=False,
                    qname=qname, txid=1, dport=33333, records=list(records), raw=raw)


def test_within_respects_label_boundary():
    assert rule3_v2.within("example.com", "example.com")
    assert rule3_v2.within("www.example.com", "example.com")
    assert not rule3_v2.within("evilexample.com", "example.com")


def test_evilexample_in_answer_is_truncated():
    e = ev("example.com", [Record("answer", "evilexample.com", "A")])
    v = rule3_v2.check(e)
    assert v is not None
    assert v.action == Action.TRUNCATE and v.rule == "R3"
    assert v.reason == "answer evilexample.com out of bailiwick"


def test_subdomain_answer_asking_parent_is_none():
    e = ev("example.com", [Record("answer", "www.example.com", "A")])
    assert rule3_v2.check(e) is None


def test_glue_with_matching_ns_is_accepted():
    e = ev("www.example.com",
           [Record("authority", "example.com", "NS"),
            Record("additional", "ns1.example.com", "A")],
           ns=[("example.com", "ns1.example.com")])
    assert rule3_v2.check(e) is None


def test_glue_without_matching_ns_is_truncated():
    e = ev("www.example.com", [Record("additional", "ns1.example.com", "A")])
    v = rule3_v2.check(e)
    assert v is not None
    assert v.action == Action.TRUNCATE
    assert v.reason == "additional ns1.example.com out of bailiwick"


def test_bank_in_additional_is_truncated():
    e = ev("www.example.com",
           [Record("authority", "example.com", "NS"),
            Record("additional", "bank.com", "A")],
           ns=[("example.com", "ns1.example.com")])
    v = rule3_v2.check(e)
    assert v is not None and v.reason == "additional bank.com out of bailiwick"


def test_tld_zone_glue_not_accepted():
    # zone "com" chỉ có 1 nhãn nên ngoại lệ glue không áp dụng
    e = ev("www.example.com",
           [Record("authority", "com", "NS"),
            Record("additional", "fb.com", "A")],
           ns=[("com", "fb.com")])
    v = rule3_v2.check(e)
    assert v is not None and v.action == Action.TRUNCATE


def test_authority_parent_zone_is_none():
    e = ev("www.example.com", [Record("authority", "example.com", "NS")])
    assert rule3_v2.check(e) is None


def test_authority_child_name_still_truncated():
    e = ev("www.example.com", [Record("authority", "ns1.www.example.com", "NS")])
    v = rule3_v2.check(e)
    assert v is not None and v.action == Action.TRUNCATE


def test_qname_none_is_none():
    e = ev("www.example.com", [Record("answer", "bank.com", "A")])
    e.qname = None
    assert rule3_v2.check(e) is None
