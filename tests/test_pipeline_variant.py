from pathlib import Path

import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.utils import wrpcap

from pops import pipeline
from pops.types import Action, Config

ROOT = Path(__file__).resolve().parents[1]
SRV, CLI = "192.0.2.53", "198.51.100.10"


def _glue_resp(qname="www.example.com", txid=0x5555):
    """Glue hợp lệ: authority example.com NS ns1.example.com, additional ns1.example.com A."""
    return (IP(src=SRV, dst=CLI) / UDP(sport=53, dport=33333) /
            DNS(id=txid, qr=1, aa=1, qd=[DNSQR(qname=qname)],
                ns=[DNSRR(rrname="example.com", type="NS", rdata="ns1.example.com", ttl=300)],
                ar=[DNSRR(rrname="ns1.example.com", type="A", rdata="192.0.2.53", ttl=300)]))


@pytest.fixture
def glue_pcap(tmp_path):
    p = tmp_path / "glue.pcap"
    pkt = _glue_resp()
    pkt.time = 1.0
    wrpcap(str(p), [pkt])
    return p


def test_baseline_truncates_valid_glue(glue_pcap):
    v = pipeline._process(glue_pcap, Config(), "baseline")[0][1]
    assert v.action == Action.TRUNCATE and v.rule == "R3"


def test_improved_accepts_valid_glue(glue_pcap):
    v = pipeline._process(glue_pcap, Config(), "improved")[0][1]
    assert v.action == Action.FORWARD


def test_unknown_variant_raises(glue_pcap):
    with pytest.raises(ValueError):
        pipeline._process(glue_pcap, Config(), "nope")


def test_default_variant_writes_unsuffixed_outputs(tmp_path, glue_pcap):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("tau: 5\nwindow: 1.0\ncms_d: 5\ncms_w: 200\nseed: 42\n", encoding="utf-8")
    out = tmp_path / "res"
    assert pipeline.main([str(glue_pcap), "--config", str(cfg), "--out", str(out)]) == 0
    assert (out / "glue_verdicts.csv").exists()
    assert not (out / "glue_improved_verdicts.csv").exists()


def test_improved_variant_writes_suffixed_outputs(tmp_path, glue_pcap):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("tau: 5\nwindow: 1.0\ncms_d: 5\ncms_w: 200\nseed: 42\n", encoding="utf-8")
    out = tmp_path / "res"
    assert pipeline.main([str(glue_pcap), "--config", str(cfg), "--out", str(out),
                          "--variant", "improved"]) == 0
    assert (out / "glue_improved_verdicts.csv").exists()
    assert (out / "glue_improved_out.pcap").exists()
    assert not (out / "glue_verdicts.csv").exists()


@pytest.mark.parametrize("k", range(1, 7))
def test_baseline_variant_reproduces_saved_verdicts(tmp_path, k):
    saved = ROOT / "results" / f"k{k}_verdicts.csv"
    if not saved.exists():
        pytest.skip("chưa có verdicts đã lưu")
    out = tmp_path / "res"
    rc = pipeline.main([str(ROOT / "data" / f"k{k}.pcap"), "--config", str(ROOT / "config.yaml"),
                        "--out", str(out), "--variant", "baseline"])
    assert rc == 0
    assert (out / f"k{k}_verdicts.csv").read_bytes() == saved.read_bytes()
