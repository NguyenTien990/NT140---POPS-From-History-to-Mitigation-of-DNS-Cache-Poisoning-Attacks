"""Quét tham số Rℓ1: ảnh hưởng của d, w, τ, W lên báo nhầm và phát hiện (chỉ chạy Rℓ1, offline).

Đọc mỗi PCAP một lần bằng pops.parser.read_pcap, rồi tạo Rule1 mới cho từng cấu hình.
Nhãn chỉ được đọc qua pops.metrics. Mọi con số là [NHÓM ĐO].
"""
import argparse
import csv
import itertools
import math
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))   # chạy trực tiếp không cần PYTHONPATH

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from pops import metrics  # noqa: E402
from pops.parser import read_pcap  # noqa: E402
from pops.rule1 import Rule1  # noqa: E402
from pops.types import Action, Config, DnsEvent, Verdict  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SEED = 42
GRID = {"d": [2, 3, 4, 5], "w": [100, 200, 500], "tau": [3, 5, 10], "W": [0.5, 1.0]}
COLUMNS = ["d", "w", "tau", "W", "seed", "fp_k7", "fp_k3", "leaked_k2", "detect_k2",
           "time_ms_k7", "counter_bits", "peak_ram_kib_k7", "N_k7", "bound_eps_n"]


def _rule1_pass(events: List[DnsEvent], cfg: Config) -> List[Verdict]:
    """Chạy Rℓ1 một lượt trên danh sách gói. Gói qname None do Rℓ1 tự bỏ qua."""
    r1 = Rule1(cfg)
    out = []
    for ev in events:
        v = r1.check(ev)
        out.append(v if v is not None else Verdict(Action.FORWARD, None, ""))
    return out


def _count_flags(events: List[DnsEvent], cfg: Config) -> int:
    """Chỉ đếm số gói bị gắn cờ, không giữ danh sách kết quả.
    Dùng cho K7 để thời gian và đỉnh RAM chỉ phản ánh Rℓ1, không tính list Verdict của harness."""
    r1 = Rule1(cfg)
    n = 0
    for ev in events:
        if r1.check(ev) is not None:
            n += 1
    return n


def _as_results(events, verdicts):
    return [(ev, v, None) for ev, v in zip(events, verdicts)]


def window_max_count(events: List[DnsEvent], W: float) -> int:
    """N = số response nhiều nhất trong một khoảng [ts_i, ts_i + W), tính từ dữ liệu [NHÓM ĐO]."""
    ts = [e.ts for e in events]   # đã sắp theo thời gian
    eps = 1e-9                    # chống sai số float ở biên nửa mở [ts_i, ts_i + W)
    best, j = 0, 0
    for i in range(len(ts)):
        while j < len(ts) and ts[j] < ts[i] + W - eps:
            j += 1
        best = max(best, j - i)
    return best


def sweep(data_dir, grid: Optional[Dict[str, list]] = None, seed: int = SEED) -> List[Dict[str, object]]:
    grid = grid or GRID
    data_dir = Path(data_dir)
    # Đọc mỗi PCAP đúng một lần
    k2 = list(read_pcap(data_dir / "k2.pcap"))
    k3 = list(read_pcap(data_dir / "k3.pcap"))
    k7 = list(read_pcap(data_dir / "k7.pcap"))
    lab2 = metrics.read_labels(data_dir / "labels_k2.csv")
    lab3 = metrics.read_labels(data_dir / "labels_k3.csv")
    lab7 = metrics.read_labels(data_dir / "labels_k7.csv")
    n_by_w = {W: window_max_count(k7, W) for W in grid["W"]}
    n_benign_k7 = sum(1 for lab in lab7.values() if lab[0] == "benign")

    rows = []
    for d, w, tau, W in itertools.product(grid["d"], grid["w"], grid["tau"], grid["W"]):
        cfg = Config(tau=tau, window=W, cms_d=d, cms_w=w, seed=seed)

        m2 = metrics.compute(_as_results(k2, _rule1_pass(k2, cfg)), lab2, 1.0)
        m3 = metrics.compute(_as_results(k3, _rule1_pass(k3, cfg)), lab3, 1.0)

        # Thời gian đo không kèm tracemalloc (tracemalloc làm chậm)
        t0 = time.perf_counter()
        n7 = _count_flags(k7, cfg)
        time_ms = (time.perf_counter() - t0) * 1000.0
        fp_k7 = n7 / n_benign_k7          # số gói K7 bị gắn cờ / số gói benign K7 (5000)

        # Đỉnh RAM đo riêng, bắt đầu sau khi đã parse xong PCAP
        tracemalloc.start()
        _count_flags(k7, cfg)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        N = n_by_w[W]
        rows.append({
            "d": d, "w": w, "tau": tau, "W": W, "seed": seed,
            "fp_k7": fp_k7,
            "fp_k3": m3["fp_rate"],
            "leaked_k2": m2["leaked_before_first_detection"],
            "detect_k2": m2["detection_rate"],
            "time_ms_k7": time_ms,
            "counter_bits": d * w * 32,
            "peak_ram_kib_k7": peak / 1024.0,
            "N_k7": N,
            "bound_eps_n": (math.e / w) * N,
        })
    return rows


def _fmt(x):
    if isinstance(x, float):
        return f"{x:.6f}"
    return str(x)


def write_csv(path, rows) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow({k: _fmt(r[k]) for k in COLUMNS})


def _select(rows, **conds):
    return sorted((r for r in rows if all(r[k] == v for k, v in conds.items())),
                  key=lambda r: (r["d"], r["w"], r["tau"]))


def make_figures(rows, out_dir) -> List[Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []

    # 1. fp_k7 theo d, mỗi đường một w (τ = 5, W = 1.0)
    fig, ax = plt.subplots(figsize=(7, 4.5))
    for w in sorted({r["w"] for r in rows}):
        pts = _select(rows, w=w, tau=5, W=1.0)
        ax.plot([r["d"] for r in pts], [r["fp_k7"] for r in pts], marker="o", label=f"w = {w}")
    ax.set_xlabel("d (số hàng băm)")
    ax.set_ylabel("fp_k7 (tỷ lệ gói benign bị gắn cờ)")
    ax.set_title("Báo nhầm Rℓ1 trên K7 theo d (τ = 5, W = 1.0)")
    ax.legend()
    ax.grid(alpha=0.3)
    p = out_dir / "fig_fp_k7_theo_d.png"
    fig.tight_layout()
    fig.savefig(p, dpi=150)
    plt.close(fig)
    paths.append(p)

    # 2. fp_k7 theo w (d = 5, τ = 5, W = 1.0), kèm cận ε·N và đường y = τ
    fig, ax = plt.subplots(figsize=(7, 4.5))
    pts = _select(rows, d=5, tau=5, W=1.0)
    ax.plot([r["w"] for r in pts], [r["fp_k7"] for r in pts], marker="o",
            color="tab:blue", label="fp_k7 (trục trái)")
    ax.set_xlabel("w (số cột)")
    ax.set_ylabel("fp_k7 (tỷ lệ)")
    ax2 = ax.twinx()
    ax2.plot([r["w"] for r in pts], [r["bound_eps_n"] for r in pts], marker="s",
             color="tab:orange", label="cận ε·N (trục phải)")
    ax2.axhline(5, color="tab:red", linestyle="--", label="τ = 5 (trục phải)")
    ax2.set_ylabel("số response (cận ε·N và τ)")
    h1, l1 = ax.get_legend_handles_labels()
    h2, l2 = ax2.get_legend_handles_labels()
    ax.legend(h1 + h2, l1 + l2, loc="upper right")
    ax.set_title("Báo nhầm Rℓ1 trên K7 theo w (d = 5, τ = 5, W = 1.0)")
    ax.grid(alpha=0.3)
    p = out_dir / "fig_fp_k7_theo_w.png"
    fig.tight_layout()
    fig.savefig(p, dpi=150)
    plt.close(fig)
    paths.append(p)

    # 3. leaked_k2 theo τ (d = 5, w = 200, W = 1.0)
    fig, ax = plt.subplots(figsize=(7, 4.5))
    pts = _select(rows, d=5, w=200, W=1.0)
    ax.plot([r["tau"] for r in pts], [r["leaked_k2"] for r in pts], marker="o")
    ax.set_xlabel("τ (ngưỡng)")
    ax.set_ylabel("leaked_k2 (gói tấn công lọt trước lần phát hiện đầu)")
    ax.set_title("Gói tấn công K2 lọt theo τ (d = 5, w = 200, W = 1.0)")
    ax.set_xticks([r["tau"] for r in pts])
    ax.grid(alpha=0.3)
    p = out_dir / "fig_leaked_k2_theo_tau.png"
    fig.tight_layout()
    fig.savefig(p, dpi=150)
    plt.close(fig)
    paths.append(p)
    return paths


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Quét tham số Rℓ1 (d, w, τ, W).")
    ap.add_argument("--data", type=Path, default=ROOT / "data")
    ap.add_argument("--out", type=Path, default=ROOT / "results")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    rows = sweep(args.data)
    write_csv(args.out / "sweep.csv", rows)
    figs = make_figures(rows, args.out)
    print(f"{len(rows)} configs -> {args.out / 'sweep.csv'}")
    for p in figs:
        print(f"figure -> {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
