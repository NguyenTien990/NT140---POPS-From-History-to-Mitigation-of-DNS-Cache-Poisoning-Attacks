from pops.rule1_v2 import Rule1V2
from pops.types import Action, Config, DnsEvent

QNAME = "www.example.com"


def ev(ts=0.0, qname=QNAME, dport=33333, txid=1, pkt_id=0):
    return DnsEvent(pkt_id=pkt_id, ts=ts, frag_offset=0, mf=False,
                    qname=qname, txid=txid, dport=dport)


def test_twenty_dports_same_qname_not_flagged():
    r = Rule1V2(Config(tau=5))
    for i in range(20):
        assert r.check(ev(ts=i * 0.01, dport=1024 + i, txid=i, pkt_id=i)) is None


def test_sixth_distinct_txid_same_query_is_flagged():
    r = Rule1V2(Config(tau=5))
    for i in range(5):
        assert r.check(ev(ts=i * 0.01, txid=100 + i, pkt_id=i)) is None
    v = r.check(ev(ts=0.05, txid=105, pkt_id=5))
    assert v is not None
    assert v.action == Action.TRUNCATE
    assert v.rule == "R1"
    assert v.reason == "distinct txid per query > tau"


def test_repeated_same_triplet_does_not_increase_count():
    r = Rule1V2(Config(tau=5))
    for i in range(50):
        # cùng (qname, dport, txid) lặp 50 lần: chỉ được đếm một lần
        assert r.check(ev(ts=i * 0.01, txid=7)) is None
    assert r.cms.estimate(f"{QNAME}|33333") == 1


def test_window_reset_clears_seen_and_counts():
    r = Rule1V2(Config(tau=5, window=1.0))
    for i in range(5):
        r.check(ev(ts=0.0, txid=i))
    assert r.check(ev(ts=1.0, txid=99)) is None      # đủ W: reset, đếm lại từ 1
    assert r.cms.estimate(f"{QNAME}|33333") == 1


def test_missing_qname_or_dport_returns_none():
    r = Rule1V2(Config())
    assert r.check(ev(qname=None)) is None
    assert r.check(ev(dport=None)) is None
