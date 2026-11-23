"""Đo trade-off của hai biến thể cải tiến [NHÓM ĐO].

- max_seen: kích thước lớn nhất của tập seen trong Rℓ1 v2 (đọc qua thuộc tính Rule1V2.max_seen).
- max_table: kích thước lớn nhất của bảng trạng thái trong Rℓ2 v2 (Rule2V2.max_table).
- time_ms_baseline / time_ms_improved: thời gian chạy toàn bộ pipeline (đọc PCAP + rule + mitigation).
Mỗi kịch bản đo một lần, máy đo ghi trong results/sweep_notes.md.
"""
import csv
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pops import pipeline  # noqa: E402
from pops.parser import read_pcap  # noqa: E402
from pops.rule1_v2 import Rule1V2  # noqa: E402
from pops.rule2_v2 import Rule2V2  # noqa: E402

SCENARIOS = ["k2", "k3", "k4", "k6", "k7", "k8", "k9", "k10"]
COLUMNS = ["scenario", "packets", "max_seen", "max_table", "time_ms_baseline", "time_ms_improved"]


def measure(data_dir: Path, cfg) -> list:
    rows = []
    for k in SCENARIOS:
        path = data_dir / f"{k}.pcap"
        events = list(read_pcap(path))
        r1, r2 = Rule1V2(cfg), Rule2V2()
        for ev in events:
            r1.check(ev)
            r2.check(ev)
        t0 = time.perf_counter()
        pipeline._process(path, cfg, "baseline")
        t_base = (time.perf_counter() - t0) * 1000.0
        t0 = time.perf_counter()
        pipeline._process(path, cfg, "improved")
        t_imp = (time.perf_counter() - t0) * 1000.0
        rows.append({"scenario": k, "packets": len(events), "max_seen": r1.max_seen,
                     "max_table": r2.max_table, "time_ms_baseline": t_base,
                     "time_ms_improved": t_imp})
    return rows


def main() -> int:
    cfg = pipeline.load_config(ROOT / "config.yaml")
    rows = measure(ROOT / "data", cfg)
    out = ROOT / "results" / "variant_measure.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow({k: (f"{r[k]:.1f}" if isinstance(r[k], float) else r[k]) for k in COLUMNS})
    for r in rows:
        print(f"{r['scenario']} packets={r['packets']} max_seen={r['max_seen']} "
              f"max_table={r['max_table']} base_ms={r['time_ms_baseline']:.1f} "
              f"imp_ms={r['time_ms_improved']:.1f}")
    print(f"written: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
