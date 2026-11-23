from pops.rule1 import Rule1
from pops.types import Action, Config, DnsEvent

QNAME = "www.example.com"


def ev(ts, qname=QNAME, pkt_id=0):
    return DnsEvent(pkt_id=pkt_id, ts=ts, frag_offset=0, mf=False,
                    qname=qname, txid=1, dport=33333)


def test_09_sixth_packet_same_domain_is_truncated():
    r = Rule1(Config(tau=5))
    for i in range(5):
        assert r.check(ev(i * 0.0001, pkt_id=i)) is None
    v = r.check(ev(0.0005, pkt_id=5))
    assert v is not None
    assert v.action == Action.TRUNCATE
    assert v.rule == "R1"
    assert v.reason == "freq > tau"


def test_10_window_resets_exactly_at_W():
    r = Rule1(Config(window=1.0))
    r.check(ev(0.0))                       # t0 = 0.0, đếm 1
    assert r.cms.estimate(QNAME) == 1
    r.check(ev(0.999))                     # 0.999 < W: chưa reset, đếm 2
    assert r.cms.estimate(QNAME) == 2
    r.check(ev(1.0))                       # 1.0 >= W: reset rồi add, đếm 1
    assert r.cms.estimate(QNAME) == 1


def test_extra_qname_none_is_not_counted():
    # Bổ sung ngoài 11 test bắt buộc: mảnh sau (qname None) không được đếm.
    r = Rule1(Config())
    assert r.check(ev(0.0, qname=None)) is None
    assert r.cms.estimate(QNAME) == 0
