"""Chạy K1–K5, so với bảng ở README mục 7 và kiểm cấu trúc gói TC; sai thì thoát mã 1."""
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from scapy.layers.dns import DNS  # noqa: E402
from scapy.layers.inet import IP, UDP  # noqa: E402
from scapy.utils import rdpcap  # noqa: E402

from pops import pipeline  # noqa: E402
from pops.parser import norm  # noqa: E402

SCENARIOS = [f"k{i}" for i in range(1, 6)]
# Thứ tự cột của bảng README mục 7, đặt theo tên khóa trong <k>_metrics.csv
COLUMNS = ["packets", "forward", "truncate", "drop", "fp_rate", "detection_rate",
           "leaked_before_first_detection", "attack_forwarded"]


def expected_from_readme(readme: Path) -> dict:
    """Trả {"k1": {cột: giá trị}} từ bảng mục 7; dấu "–" là NA."""
    rows, in_section = {}, False
    for line in readme.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            in_section = line.startswith("## 7.")
        elif in_section and line.startswith("| K"):
            name, *cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) != len(COLUMNS):
                raise ValueError(f"dong {name} khong du {len(COLUMNS)} cot")
            rows[name.lower()] = {col: "NA" if c == "–" else float(c.replace(",", "."))
                                  for col, c in zip(COLUMNS, cells)}
    return rows


def compare(expected: dict, actual: dict) -> list:
    errors = []
    for col, want in expected.items():
        got = actual[col]
        if want == "NA" or got == "NA":
            ok = want == got
        else:
            ok = abs(float(got) - want) < 1e-9    # cả hai làm tròn tối đa 4 chữ số
        if not ok:
            errors.append(f"{col}: README ghi {want}, chay ra {got}")
    return errors


def check_tc(name: str, out_dir: Path):
    """Mỗi gói cắt phải nguyên vẹn, TC=1, AN=NS=AR=0 và chỉ còn Question. Trả (lỗi, số gói đã kiểm)."""
    with open(out_dir / f"{name}_verdicts.csv", newline="", encoding="utf-8") as f:
        sent = [r for r in csv.DictReader(f) if r["action"] != "DROP"]
    packets = rdpcap(str(out_dir / f"{name}_out.pcap"))
    if len(packets) != len(sent):
        return [f"out.pcap co {len(packets)} goi, verdicts co {len(sent)}"], 0
    errors, checked = [], 0
    for row, pkt in zip(sent, packets):
        if row["action"] != "TRUNCATE":
            continue
        checked += 1
        ip = pkt[IP]
        dns = DNS(bytes(ip[UDP].payload))
        ok = (not ip.flags.MF and ip.frag == 0
              and dns.tc == 1 and dns.ancount == dns.nscount == dns.arcount == 0
              and dns.qdcount == 1 and norm(dns.qd[0].qname) == row["qname"]
              and ip[UDP].len == 8 + 12 + len(bytes(dns.qd[0])))
        if not ok:
            errors.append(f"goi {row['pkt_id']}: goi cat sai cau truc")
    return errors, checked


def main() -> int:
    data, out = ROOT / "data", ROOT / "results"
    expected = expected_from_readme(ROOT / "README.md")
    if sorted(expected) != sorted(SCENARIOS):
        print("LOI: khong doc du 5 dong K1-K5 trong README muc 7")
        return 1

    failures, total_tc = 0, 0
    for name in SCENARIOS:
        pipeline.main([str(data / f"{name}.pcap"), "--config", str(ROOT / "config.yaml"),
                       "--labels", str(data / f"labels_{name}.csv"), "--out", str(out)])
        with open(out / f"{name}_metrics.csv", newline="", encoding="utf-8") as f:
            actual = {r["key"]: r["value"] for r in csv.DictReader(f)}
        tc_errors, checked = check_tc(name, out)
        errors = compare(expected[name], actual) + tc_errors
        for e in errors:
            print(f"  SAI {name} {e}")
        failures += len(errors)
        total_tc += checked

    if total_tc == 0:
        print("  SAI khong co goi TC nao de kiem")
        failures += 1
    print(f"K1-K5: {'DAT' if not failures else f'KHONG DAT ({failures} loi)'}; "
          f"da kiem cau truc {total_tc} goi TC")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
