import csv
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import gen_pcap  # noqa: E402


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
    assert len(list(a.glob("k*.pcap"))) == 6
    assert len(list(a.glob("labels_k*.csv"))) == 6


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
