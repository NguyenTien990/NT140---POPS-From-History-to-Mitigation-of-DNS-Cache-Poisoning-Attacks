from pops import rule3
from pops.types import Action, DnsEvent, Record

QNAME = "www.example.com"


def ev(qname=QNAME, records=()):
    return DnsEvent(pkt_id=0, ts=0.0, frag_offset=0, mf=False,
                    qname=qname, txid=1, dport=33333, records=list(records))


def test_answer_within_scope_returns_none():
    e = ev(records=[Record("answer", "www.example.com", "A")])
    assert rule3.check(e) is None


def test_answer_out_of_bailiwick_is_truncated():
    e = ev(records=[Record("answer", "bank.com", "A")])
    v = rule3.check(e)
    assert v is not None
    assert v.action == Action.TRUNCATE
    assert v.rule == "R3"
    assert v.reason == "answer bank.com out of bailiwick"


def test_authority_parent_zone_returns_none():
    e = ev(records=[Record("authority", "example.com", "NS")])
    assert rule3.check(e) is None


def test_authority_child_name_is_truncated():
    e = ev(records=[Record("authority", "ns1.www.example.com", "NS")])
    v = rule3.check(e)
    assert v is not None
    assert v.action == Action.TRUNCATE
    assert v.rule == "R3"
    assert v.reason == "authority ns1.www.example.com out of bailiwick"


def test_glue_in_additional_is_truncated():
    # Glue hợp lệ về mặt thực tế, nhưng theo đúng Alg. 4 thì bị coi là vi phạm.
    e = ev(records=[Record("additional", "ns1.example.com", "A")])
    v = rule3.check(e)
    assert v is not None
    assert v.action == Action.TRUNCATE
    assert v.rule == "R3"
    assert v.reason == "additional ns1.example.com out of bailiwick"


def test_evilexample_passes_baseline_endswith():
    # Baseline cho qua vì EndsWith không xét ranh giới nhãn.
    e = ev(qname="example.com", records=[Record("answer", "evilexample.com", "A")])
    assert rule3.check(e) is None


def test_qname_none_returns_none():
    e = ev(qname=None, records=[Record("answer", "bank.com", "A")])
    assert rule3.check(e) is None
