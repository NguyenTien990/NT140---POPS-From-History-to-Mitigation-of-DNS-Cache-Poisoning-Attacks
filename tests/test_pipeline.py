import csv

from scapy.layers.dns import DNS, DNSQR, DNSRR, DNSRROPT
from scapy.layers.inet import IP, UDP, fragment
from scapy.utils import rdpcap, wrpcap

from pops import metrics as metrics_mod
from pops import mitigation, pipeline
from pops.parser import read_pcap
from pops.types import Action, Config

SRV, CLI = "192.0.2.53", "198.51.100.10"


def _resp(qname, txid=0x1111, an=None, ar=None):
    return (IP(src=SRV, dst=CLI) / UDP(sport=53, dport=33333) /
            DNS(id=txid, qr=1, aa=1, qd=[DNSQR(qname=qname, qtype="A")],
                an=[an] if an is not None else [],
                ar=[ar] if ar is not None else []))


def _big(qname, txid):
    rrs = [DNSRR(rrname=qname, type="A", rdata=f"192.0.2.{100 + i}", ttl=300) for i in range(20)]
    return (IP(src=SRV, dst=CLI, id=txid) / UDP(sport=53, dport=33333) /
            DNS(id=txid, qr=1, aa=1, qd=[DNSQR(qname=qname, qtype="A")], an=rrs))


def _write(path, pkts):
    for i, p in enumerate(pkts):
        p.time = 1.0 + i * 0.01
    wrpcap(str(path), pkts)


def test_drop_is_not_overwritten_and_mitigation_not_called(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(mitigation, "truncate", lambda raw: calls.append(raw) or b"")
    frags = fragment(_big("www.example.com", 0x2222), fragsize=256)
    pcap = tmp_path / "drop.pcap"
    _write(pcap, [frags[1]])
    results = pipeline.process(pcap, Config())
    v = results[0][1]
    assert v.action == Action.DROP
    assert v.rule == "R2"
    assert v.reason == "later fragment"
    assert calls == []


def test_rule1_still_counts_when_rule2_truncates_first_fragment(tmp_path):
    frags = fragment(_big("www.example.com", 0x2222), fragsize=256)
    pcap = tmp_path / "cms.pcap"
    _write(pcap, [frags[0],
                  _resp("www.example.com", txid=0x3333,
                        an=DNSRR(rrname="www.example.com", type="A", rdata="192.0.2.9"))])
    results = pipeline.process(pcap, Config(tau=1))
    first, second = results[0][1], results[1][1]
    assert first.action == Action.TRUNCATE and first.rule == "R2"
    assert first.reason == "first fragment"
    # gói thứ 2 vượt tau chỉ khi R1 đã đếm mảnh đầu (count 2 > 1)
    assert second.action == Action.TRUNCATE and second.rule == "R1"
    assert second.reason == "freq > tau"


def test_rule_order_is_r2_then_r1_then_r3(tmp_path):
    frags = fragment(_big("www.example.com", 0x2222), fragsize=256)
    pcap = tmp_path / "order.pcap"
    _write(pcap, [
        frags[0],
        _resp("www.example.com", txid=0x4444,
              an=DNSRR(rrname="bank.com", type="A", rdata="203.0.113.66")),
    ])
    results = pipeline.process(pcap, Config(tau=0))
    first, second = results[0][1], results[1][1]
    assert first.rule == "R2"
    assert first.reason == "first fragment; freq > tau"
    assert second.rule == "R1"
    assert second.reason == "freq > tau; answer bank.com out of bailiwick"


def test_truncate_failure_becomes_drop(tmp_path):
    # fragsize=24: mảnh đầu không chứa đủ question → mitigation.truncate raise ValueError
    frags = fragment(_big("www.example.com", 0x2222), fragsize=24)
    pcap = tmp_path / "short.pcap"
    _write(pcap, [frags[0]])
    v = pipeline.process(pcap, Config())[0][1]
    assert v.action == Action.DROP
    assert v.rule == "R2"
    assert "truncate lỗi" in v.reason


def test_cli_writes_outputs_and_metrics(tmp_path):
    pcap = tmp_path / "smoke.pcap"
    _write(pcap, [
        _resp("ok.example.com", an=DNSRR(rrname="ok.example.com", type="A", rdata="192.0.2.5")),
        _resp("www.example.com", an=DNSRR(rrname="bank.com", type="A", rdata="203.0.113.66")),
    ])
    labels = tmp_path / "labels.csv"
    with open(labels, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["pkt_id", "label", "scenario"])
        w.writerows([[0, "benign", "smoke"], [1, "attack", "smoke"]])
    cfg = tmp_path / "config.yaml"
    cfg.write_text("tau: 5\nwindow: 1.0\ncms_d: 5\ncms_w: 200\nseed: 42\n", encoding="utf-8")
    out = tmp_path / "results"

    rc = pipeline.main([str(pcap), "--config", str(cfg), "--labels", str(labels), "--out", str(out)])
    assert rc == 0

    with open(out / "smoke_verdicts.csv", newline="", encoding="utf-8") as f:
        actions = [r["action"] for r in csv.DictReader(f)]
    assert actions == ["FORWARD", "TRUNCATE"]
    assert len(rdpcap(str(out / "smoke_out.pcap"))) == 2

    with open(out / "smoke_metrics.csv", newline="", encoding="utf-8") as f:
        metrics = {r["key"]: r["value"] for r in csv.DictReader(f)}
    assert metrics["fp_rate"] == "0.0000"
    assert metrics["detection_rate"] == "1.0000"
    assert metrics["leaked_before_first_detection"] == "0"
    assert metrics["attack_forwarded"] == "0"
    assert metrics["tc_valid_rate"] == "1.0000"
    assert metrics["seed"] == "42"


def test_attack_forwarded_counts_forwarded_attacks_after_detection(tmp_path):
    pcap = tmp_path / "af.pcap"
    _write(pcap, [
        # tấn công 1: bank.com trong answer → R3 TRUNCATE (phát hiện đầu tiên)
        _resp("www.example.com", an=DNSRR(rrname="bank.com", type="A", rdata="203.0.113.66")),
        # tấn công 2: evilexample.com trong answer → EndsWith cho qua → FORWARD (lọt sau đó)
        _resp("example.com", txid=0x2222,
              an=DNSRR(rrname="evilexample.com", type="A", rdata="203.0.113.66")),
    ])
    results = pipeline.process(pcap, Config())
    assert results[0][1].action == Action.TRUNCATE
    assert results[1][1].action == Action.FORWARD
    labels = {0: ("attack", "af"), 1: ("attack", "af")}
    m = metrics_mod.compute(results, labels, 1.0)
    assert m["leaked_before_first_detection"] == 0
    assert m["attack_forwarded"] == 1


def _edns(qname, extra_ar=()):
    """Response có OPT (EDNS) đứng trước các bản ghi Additional khác."""
    return (IP(src=SRV, dst=CLI) / UDP(sport=53, dport=33333) /
            DNS(id=0x5555, qr=1, aa=1, qd=[DNSQR(qname=qname, qtype="A")],
                an=[DNSRR(rrname=qname, type="A", rdata="192.0.2.9")],
                ar=[DNSRROPT(rclass=1232), *extra_ar]))


def test_clean_response_with_opt_is_forwarded(tmp_path):
    pcap = tmp_path / "opt.pcap"
    _write(pcap, [_edns("www.example.com")])
    assert [r.rtype for r in read_pcap(pcap)[0].records] == ["A", "OPT"]
    assert pipeline.process(pcap, Config())[0][1].action == Action.FORWARD


def test_opt_does_not_hide_out_of_bailiwick_record(tmp_path):
    pcap = tmp_path / "opt_bad.pcap"
    _write(pcap, [_edns("www.example.com", [DNSRR(rrname="bank.com", type="A", rdata="203.0.113.66")])])
    _, v, out = pipeline.process(pcap, Config())[0]
    assert v.action == Action.TRUNCATE and v.rule == "R3"
    assert v.reason == "additional bank.com out of bailiwick"
    dns = DNS(bytes(IP(out)[UDP].payload))
    assert dns.tc == 1 and dns.ancount == dns.nscount == dns.arcount == 0
