from pops import rule2
from pops.types import Action, DnsEvent


def ev(frag_offset=0, mf=False):
    return DnsEvent(pkt_id=0, ts=0.0, frag_offset=frag_offset, mf=mf,
                    qname=None, txid=None, dport=None)


def test_not_fragmented_returns_none():
    assert rule2.check(ev(frag_offset=0, mf=False)) is None


def test_first_fragment_is_truncated():
    v = rule2.check(ev(frag_offset=0, mf=True))
    assert v is not None
    assert v.action == Action.TRUNCATE
    assert v.rule == "R2"
    assert v.reason == "first fragment"


def test_later_fragment_is_dropped():
    v = rule2.check(ev(frag_offset=185, mf=False))
    assert v is not None
    assert v.action == Action.DROP
    assert v.rule == "R2"
    assert v.reason == "later fragment"
