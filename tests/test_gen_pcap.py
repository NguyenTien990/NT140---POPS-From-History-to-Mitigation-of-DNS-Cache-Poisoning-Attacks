import csv
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import gen_pcap  # noqa: E402
from pops.parser import read_pcap  # noqa: E402


def _sha256_map(d: Path):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(d.iterdir())}


def _label_counts(d: Path, stem: str):
    with open(d / f"labels_{stem}.csv", newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    attack = sum(r["label"] == "attack" for r in rows)
    benign = sum(r["label"] == "benign" for r in rows)
    return attack, benign


def test_same_seed_gives_identical_files(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    gen_pcap.generate(a)
    gen_pcap.generate(b)
    assert _sha256_map(a) == _sha256_map(b)
    assert len(list(a.glob("k*.pcap"))) == 5
    assert len(list(a.glob("labels_k*.csv"))) == 5


def test_label_counts_match_spec(tmp_path):
    gen_pcap.generate(tmp_path)
    assert _label_counts(tmp_path, "k1") == (300, 50)
    assert _label_counts(tmp_path, "k2") == (0, 50)
    assert _label_counts(tmp_path, "k3") == (20, 80)
    assert _label_counts(tmp_path, "k4") == (30, 90)
    assert _label_counts(tmp_path, "k5") == (15, 40)


def test_k4_fake_fragments_share_ip_id_with_real_response(tmp_path):
    gen_pcap.generate(tmp_path)
    events = list(read_pcap(tmp_path / "k4.pcap"))
    with open(tmp_path / "labels_k4.csv", newline="", encoding="utf-8") as f:
        labels = {int(r["pkt_id"]): r["label"] for r in csv.DictReader(f)}
    benign_ids = {int.from_bytes(e.raw[4:6], "big") for e in events if labels[e.pkt_id] == "benign"}
    attack = [e for e in events if labels[e.pkt_id] == "attack"]
    assert len(attack) == 30
    for e in attack:
        assert e.frag_offset > 0
        assert int.from_bytes(e.raw[4:6], "big") in benign_ids


def test_source_has_no_packet_sending_calls():
    src = (ROOT / "tools" / "gen_pcap.py").read_text(encoding="utf-8")
    for forbidden in ["send(", "sendp(", "sr(", "sr1("]:
        assert forbidden not in src
