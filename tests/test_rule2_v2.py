from scapy.layers.inet import IP, UDP, fragment
from scapy.layers.dns import DNS, DNSQR, DNSRR

from pops.rule2_v2 import Rule2V2
from pops.types import Action, DnsEvent

SRV, CLI = "192.0.2.53", "198.51.100.10"


def _frags(ipid=0x1234, n=20):
    pkt = (IP(src=SRV, dst=CLI, id=ipid) / UDP(sport=53, dport=33333) /
           DNS(id=1, qr=1, qd=[DNSQR(qname="www.example.com")],
               an=[DNSRR(rrname="www.example.com", type="A", rdata=f"192.0.2.{100 + i}")
                   for i in range(n)]))
    return fragment(pkt, fragsize=256)


def _ev(pkt, ts):
    ip = IP(bytes(pkt))
    return DnsEvent(pkt_id=0, ts=ts, frag_offset=int(ip.frag), mf=bool(ip.flags.MF),
                    qname=None, txid=None, dport=None, records=[], raw=bytes(ip))


def test_first_then_later_fragment_same_key_both_none():
    f = _frags()
    r = Rule2V2()
    assert r.check(_ev(f[0], 1.0)) is None
    assert r.check(_ev(f[1], 1.01)) is None


def test_later_fragment_alone_is_dropped():
    f = _frags()
    r = Rule2V2()
    v = r.check(_ev(f[1], 1.0))
    assert v is not None
    assert v.action == Action.DROP
    assert v.rule == "R2"
    assert v.reason == "later fragment before first fragment"


def test_later_fragment_before_first_fragment_is_dropped():
    f = _frags()
    r = Rule2V2()
    assert r.check(_ev(f[1], 1.0)) is not None     # đến trước
    assert r.check(_ev(f[0], 1.01)) is None        # mảnh đầu thật đến sau
    assert r.check(_ev(f[2], 1.02)) is None        # mảnh sau thật đúng thứ tự thì cho qua


def test_first_fragment_older_than_timeout_then_later_is_dropped():
    f = _frags()
    r = Rule2V2(timeout=30.0)
    assert r.check(_ev(f[0], 0.0)) is None
    v = r.check(_ev(f[1], 31.0))
    assert v is not None and v.action == Action.DROP


def test_non_fragmented_packet_is_none():
    pkt = IP(src=SRV, dst=CLI, id=5) / UDP(sport=53, dport=33333) / DNS(id=1, qr=1)
    assert Rule2V2().check(_ev(pkt, 0.0)) is None
