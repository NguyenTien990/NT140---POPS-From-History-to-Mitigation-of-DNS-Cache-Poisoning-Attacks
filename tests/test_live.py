from scapy.layers.dns import DNS, DNSQR, DNSRR, DNSRROPT
from scapy.layers.inet import IP, UDP, fragment

from pops.live import LivePops
from pops.types import Config

SRV, CLI = "172.30.2.53", "172.30.1.53"


def _resp(qname, an, ar=(), ns=()):
    return (IP(src=SRV, dst=CLI, id=7) / UDP(sport=53, dport=40000) /
            DNS(id=9, qr=1, aa=1, qd=[DNSQR(qname=qname)], an=list(an), ns=list(ns), ar=list(ar)))


def _a(name):
    return DNSRR(rrname=name, type="A", rdata="203.0.113.10", ttl=0)


def _big_frags():
    txt = DNSRR(rrname="big.lab.test", type="TXT", rdata=["x" * 200] * 10)
    return [bytes(f) for f in fragment(_resp("big.lab.test", [txt]), fragsize=1480)]


def test_clean_response_is_forwarded_byte_for_byte():
    raw = bytes(_resp("www.lab.test", [_a("www.lab.test")], ar=[DNSRROPT()]))
    out, rec = LivePops(Config()).handle(raw, 1.0)
    assert out == raw
    assert rec["action"] == "FORWARD" and rec["r3"] == "pass"
    assert rec["r1"] == {"count": 1, "window_ms": 0.0}


def test_first_fragment_becomes_one_tc_packet_and_later_is_dropped():
    first, later = _big_frags()[:2]
    pops = LivePops(Config(), rules=["R2"])
    out, rec = pops.handle(first, 1.0)
    assert rec["action"] == "TRUNCATE" and rec["in"]["mf"] == 1 and rec["in"]["offset"] == 0
    assert rec["out"] == {"src": SRV, "dst": CLI, "ipid": 7, "len": len(out),
                          "mf": 0, "offset": 0, "txid": 9, "tc": 1}
    out, rec = pops.handle(later, 1.001)
    assert out is None and rec["action"] == "DROP" and rec["in"]["offset"] > 0
    assert rec["in"]["ipid"] == 7


def test_sixth_response_for_same_name_matches_r1():
    pops = LivePops(Config())
    raw = bytes(_resp("r1.lab.test", [_a("r1.lab.test")]))
    records = [pops.handle(raw, 10.0 + i * 0.01)[1] for i in range(6)]
    assert [r["r1"]["count"] for r in records] == [1, 2, 3, 4, 5, 6]
    assert [r["action"] for r in records] == ["FORWARD"] * 5 + ["TRUNCATE"]
    assert records[5]["matched"] == ["R1"]


def test_referral_glue_matches_r3_and_log_names_the_record():
    ns = DNSRR(rrname="child.lab.test", type="NS", rdata="ns.child.lab.test")
    glue = DNSRR(rrname="ns.child.lab.test", type="A", rdata="172.30.2.54")
    raw = bytes(_resp("www.child.lab.test", [], ns=[ns], ar=[glue, DNSRROPT()]))
    out, rec = LivePops(Config()).handle(raw, 1.0)
    assert rec["action"] == "TRUNCATE" and rec["matched"] == ["R3"]
    assert rec["r3"] == "additional ns.child.lab.test out of bailiwick"
    assert rec["out"]["tc"] == 1


def test_r3_reports_no_data_when_there_is_nothing_to_check():
    raw = bytes(_resp("nx.lab.test", [], ar=[DNSRROPT()]))
    assert LivePops(Config()).handle(raw, 1.0)[1]["r3"] == "no_data"


def test_experiment_modes_pass_or_drop_without_changing_the_decision():
    first = _big_frags()[0]
    out, rec = LivePops(Config(), mode="pass").handle(first, 1.0)
    assert out == first and rec["action"] == "TRUNCATE" and rec["applied"] == "FORWARD"
    out, rec = LivePops(Config(), mode="drop").handle(first, 1.0)
    assert out is None and rec["applied"] == "DROP"


def test_non_dns_udp_is_forwarded_but_broken_port_53_is_dropped():
    other = bytes(IP(src=SRV, dst=CLI) / UDP(sport=5000, dport=6000) / b"abc")
    broken = bytes(IP(src=SRV, dst=CLI) / UDP(sport=53, dport=6000) / b"\x01\x02\x03")
    pops = LivePops(Config())
    assert pops.handle(other, 1.0)[0] == other
    assert pops.handle(broken, 1.0)[0] is None
