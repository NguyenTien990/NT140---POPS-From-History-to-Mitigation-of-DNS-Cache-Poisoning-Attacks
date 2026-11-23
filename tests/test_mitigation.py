import struct

import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, UDP, fragment

from pops.mitigation import truncate

SRV, CLI = "192.0.2.53", "198.51.100.10"


def _response(qname="www.example.com", n_answers=2):
    an = [DNSRR(rrname=qname, type="A", rdata=f"203.0.113.{i + 1}", ttl=300)
          for i in range(n_answers)]
    return (IP(src=SRV, dst=CLI, ttl=57, id=4242) /
            UDP(sport=53, dport=33333) /
            DNS(id=0x1234, qr=1, aa=1, qd=[DNSQR(qname=qname)], an=an,
                ns=[DNSRR(rrname="example.com", type="NS", rdata="ns1.example.com", ttl=300)],
                ar=[DNSRR(rrname="ns1.example.com", type="A", rdata="192.0.2.53", ttl=300)]))


def _dns_of(out: bytes) -> DNS:
    return DNS(bytes(IP(out)[UDP].payload))


def test_output_parses_back_with_tc_and_zero_counts():
    out = truncate(bytes(_response()))
    ip = IP(out)
    assert ip.src == SRV and ip.dst == CLI
    assert ip.ttl == 57 and ip.id == 4242
    assert ip[UDP].sport == 53 and ip[UDP].dport == 33333
    dns = _dns_of(out)
    assert dns.tc == 1
    assert dns.ancount == 0
    assert dns.nscount == 0
    assert dns.arcount == 0
    assert dns.qdcount == 1


def test_question_is_preserved_byte_for_byte():
    orig = _response()
    out = truncate(bytes(orig))
    out_dns = bytes(IP(out)[UDP].payload)
    qd = orig[DNS].qd
    qd = qd[0] if isinstance(qd, list) else qd   # scapy 2.8: qd là PacketListField
    assert out_dns[12:] == bytes(qd)


def test_raw_input_is_not_modified():
    raw = bytes(_response())
    snapshot = bytes(raw)
    truncate(raw)
    assert raw == snapshot


def test_first_fragment_from_fragment_function_is_truncated():
    frags = fragment(_response(n_answers=20), fragsize=64)
    first = bytes(frags[0])
    assert IP(first).flags.MF and IP(first).frag == 0
    out = truncate(first)
    dns = _dns_of(out)
    assert dns.tc == 1
    assert dns.ancount == 0 and dns.nscount == 0 and dns.arcount == 0
    q = dns.qd[0] if isinstance(dns.qd, list) else dns.qd
    assert q.qname == b"www.example.com."


def test_compression_pointer_in_question_raises():
    hdr = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 0, 0, 0)
    question = b"\xc0\x0c" + b"\x00\x01\x00\x01"   # con trỏ nén trong question
    raw = bytes(IP(src=SRV, dst=CLI) / UDP(sport=53, dport=33333) / (hdr + question))
    with pytest.raises(ValueError):
        truncate(raw)
