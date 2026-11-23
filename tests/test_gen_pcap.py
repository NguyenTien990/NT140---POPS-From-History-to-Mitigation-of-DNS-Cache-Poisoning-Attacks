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
    assert len(list(a.glob("k*.pcap"))) == 10  # K1..K5, K6, K7..K10
    assert len(list(a.glob("labels_k*.csv"))) == 10


def test_k8_k10_label_counts(tmp_path):
    gen_pcap.generate(tmp_path)
    assert _label_counts(tmp_path, "k8") == (300, 20)     # 300 attack, 20 benign
    assert _label_counts(tmp_path, "k9") == (30, 90)      # 30 mảnh giả, 90 mảnh thật (3 mảnh × 30 response)
    assert _label_counts(tmp_path, "k10") == (20, 30)     # 10 + 5 + 5 attack, 30 benign


def test_k9_fake_fragments_share_ip_id_with_real_response(tmp_path):
    gen_pcap.generate(tmp_path)
    events = list(read_pcap(tmp_path / "k9.pcap"))
    with open(tmp_path / "labels_k9.csv", newline="", encoding="utf-8") as f:
        labels = {int(r["pkt_id"]): r["label"] for r in csv.DictReader(f)}
    benign_ids = {int.from_bytes(e.raw[4:6], "big") for e in events if labels[e.pkt_id] == "benign"}
    attack = [e for e in events if labels[e.pkt_id] == "attack"]
    assert len(attack) == 30
    for e in attack:
        assert e.frag_offset > 0                          # mảnh sau giả
        assert int.from_bytes(e.raw[4:6], "big") in benign_ids


def test_k7_benign_load_one_per_name_per_second(tmp_path):
    gen_pcap.generate(tmp_path)
    assert _label_counts(tmp_path, "k7") == (0, 5000)
    events = list(read_pcap(tmp_path / "k7.pcap"))
    assert len(events) == 5000
    expected = {f"load{n:04d}.example.com" for n in range(1, 1001)}
    for sec in range(5):
        names = [e.qname for e in events if sec <= e.ts < sec + 1]
        assert len(names) == 1000                 # 1000 response mỗi giây
        assert set(names) == expected             # mỗi tên đúng 1 lần trong giây đó
        assert len(set(names)) == 1000


def test_source_has_no_packet_sending_calls():
    src = (ROOT / "tools" / "gen_pcap.py").read_text(encoding="utf-8")
    for forbidden in ["send(", "sendp(", "sr(", "sr1("]:
        assert forbidden not in src


def test_label_counts_match_spec(tmp_path):
    gen_pcap.generate(tmp_path)
    assert _label_counts(tmp_path, "k1") == (0, 200)
    assert _label_counts(tmp_path, "k2") == (300, 50)
    assert _label_counts(tmp_path, "k3") == (0, 50)
    k4_attack, k4_benign = _label_counts(tmp_path, "k4")
    assert k4_attack == 20                    # 20 mảnh sau đứng một mình
    assert k4_benign > 20 + 20                # 20 gói nguyên + mọi mảnh của 20 response lớn
    assert _label_counts(tmp_path, "k5") == (15, 40)
    # K6 = K1..K5 nối nhau: nhãn giữ nguyên, tổng bằng tổng các kịch bản
    k6_attack, k6_benign = _label_counts(tmp_path, "k6")
    assert k6_attack == 300 + k4_attack + 15
    assert k6_benign == 200 + 50 + 50 + k4_benign + 40
