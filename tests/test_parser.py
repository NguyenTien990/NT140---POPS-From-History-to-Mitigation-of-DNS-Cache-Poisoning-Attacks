from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP, fragment
from scapy.packet import Raw
from scapy.utils import wrpcap

from pops.parser import read_pcap, read_pcap_with_stats

SRV, CLI = "192.0.2.53", "198.51.100.10"


def _a(name, ip="203.0.113.1"):
    return DNSRR(rrname=name, type="A", rdata=ip, ttl=300)


def _response(qname, txid=0x1234, an=(), ns=(), ar=()):
    return (IP(src=SRV, dst=CLI) /
            UDP(sport=53, dport=33333) /
            DNS(id=txid, qr=1, aa=1, qd=[DNSQR(qname=qname)],
                an=list(an), ns=list(ns), ar=list(ar)))


def _write(path, pkts):
    for i, p in enumerate(pkts):
        p.time = 1.0 + i * 0.01
    wrpcap(str(path), pkts)


def test_normalizes_case_and_trailing_dot(tmp_path):
    pcap = tmp_path / "norm.pcap"
    _write(pcap, [_response(
        "WWW.Example.COM.",
        an=[_a("WWW.Example.COM.")],
        ns=[DNSRR(rrname="Example.COM.", type="NS", rdata="NS1.Example.COM.", ttl=300)],
        ar=[_a("NS1.Example.COM.", "192.0.2.53")],
    )])
    events, skipped = read_pcap_with_stats(pcap)
    assert skipped == 0 and len(events) == 1
    ev = events[0]
    assert ev.qname == "www.example.com"
    assert [(r.section, r.name, r.rtype) for r in ev.records] == [
        ("answer", "www.example.com", "A"),
        ("authority", "example.com", "NS"),
        ("additional", "ns1.example.com", "A"),
    ]


def test_later_fragment_has_no_qname_or_records(tmp_path):
    pcap = tmp_path / "frag.pcap"
    frags = fragment(_response("www.example.com", an=[_a("www.example.com")] * 20),
                     fragsize=256)
    _write(pcap, frags)
    events, _ = read_pcap_with_stats(pcap)
    later = [e for e in events if e.frag_offset > 0]
    assert later, "phải có mảnh sau"
    for e in later:
        assert e.qname is None
        assert e.txid is None
        assert e.records == []


def test_first_fragment_has_correct_qname_txid_dport(tmp_path):
    pcap = tmp_path / "first.pcap"
    frags = fragment(_response("www.example.com", txid=0xBEEF,
                               an=[_a("www.example.com")] * 20), fragsize=256)
    _write(pcap, frags)
    events, _ = read_pcap_with_stats(pcap)
    first = events[0]
    assert first.frag_offset == 0 and first.mf is True
    assert first.qname == "www.example.com"
    assert first.txid == 0xBEEF
    assert first.dport == 33333
    assert first.records == []


def test_pkt_id_starts_at_zero_and_counts_skipped_packets(tmp_path):
    pcap = tmp_path / "ids.pcap"
    _write(pcap, [
        _response("a.example.com"),                                   # 0: giữ
        IP(src=SRV, dst=CLI) / TCP(sport=80, dport=1234),            # 1: bỏ (không UDP)
        IP(src=CLI, dst=SRV) / UDP(sport=33333, dport=53) /
        DNS(id=1, qr=0, qd=DNSQR(qname="x.example.com")),             # 2: bỏ (query, qr=0)
        _response("b.example.com"),                                   # 3: giữ
    ])
    events, skipped = read_pcap_with_stats(pcap)
    assert [e.pkt_id for e in events] == [0, 3]
    assert skipped == 2
    assert [e.pkt_id for e in read_pcap(pcap)] == [0, 3]


def test_malformed_packet_is_skipped_without_crash(tmp_path):
    pcap = tmp_path / "bad.pcap"
    _write(pcap, [
        IP(src=SRV, dst=CLI) / UDP(sport=53, dport=33333) / Raw(load=b"\x12\x34\x81"),
        _response("ok.example.com"),
    ])
    events, skipped = read_pcap_with_stats(pcap)
    assert skipped == 1
    assert [e.pkt_id for e in events] == [1]
