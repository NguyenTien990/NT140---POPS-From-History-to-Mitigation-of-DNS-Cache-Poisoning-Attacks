"""Quét tham số Rℓ1 (d, w, τ, W) trên K2, K3, K7; chỉ chạy Rℓ1, offline."""
import argparse
import csv
import itertools
import math
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from pops import metrics  # noqa: E402
from pops.parser import read_pcap  # noqa: E402
from pops.rule1 import Rule1  # noqa: E402
from pops.types import Action, Config, DnsEvent, Verdict  # noqa: E402

SEED = 42
GRID = {"d": [2, 3, 4, 5], "w": [100, 200, 500], "tau": [3, 5, 10], "W": [0.5, 1.0]}
COLUMNS = ["d", "w", "tau", "W", "seed", "fp_k7", "fp_k3", "leaked_k2", "detect_k2",
           "time_ms_k7", "counter_bits", "peak_ram_kib_k7", "N_k7", "bound_eps_n"]


FORWARD = Verdict(Action.FORWARD, None, "")


def _rule1_metrics(events: List[DnsEvent], labels, cfg: Config):
    """Chỉ chạy Rℓ1 rồi tính metrics."""
    r1 = Rule1(cfg)
    return metrics.compute([(ev, r1.check(ev) or FORWARD, None) for ev in events], labels, 1.0)


def _count_flags(events: List[DnsEvent], cfg: Config) -> int:
    """Không giữ danh sách kết quả, để thời gian và RAM đo được chỉ là của Rℓ1."""
    r1 = Rule1(cfg)
    return sum(r1.check(ev) is not None for ev in events)


def window_max_count(events: List[DnsEvent], W: float) -> int:
    """N = số response nhiều nhất trong một khoảng [ts_i, ts_i + W)."""
    ts = [e.ts for e in events]
    best = j = 0
    for i in range(len(ts)):
        while j < len(ts) and ts[j] < ts[i] + W - 1e-9:   # 1e-9: sai số float ở biên
            j += 1
        best = max(best, j - i)
    return best


def sweep(data_dir, grid: Optional[Dict[str, list]] = None, seed: int = SEED) -> List[Dict[str, object]]:
    grid = grid or GRID
    data_dir = Path(data_dir)
    k2, k3, k7 = (read_pcap(data_dir / f"k{k}.pcap") for k in (2, 3, 7))
    lab2, lab3, lab7 = (metrics.read_labels(data_dir / f"labels_k{k}.csv") for k in (2, 3, 7))
    n_by_w = {W: window_max_count(k7, W) for W in grid["W"]}
    n_benign_k7 = sum(lab[0] == "benign" for lab in lab7.values())

    rows = []
    for d, w, tau, W in itertools.product(grid["d"], grid["w"], grid["tau"], grid["W"]):
        cfg = Config(tau=tau, window=W, cms_d=d, cms_w=w, seed=seed)
        m2 = _rule1_metrics(k2, lab2, cfg)
        m3 = _rule1_metrics(k3, lab3, cfg)

        t0 = time.perf_counter()
        fp_k7 = _count_flags(k7, cfg) / n_benign_k7
        time_ms = (time.perf_counter() - t0) * 1000.0

        tracemalloc.start()
        _count_flags(k7, cfg)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        rows.append({
            "d": d, "w": w, "tau": tau, "W": W, "seed": seed,
            "fp_k7": fp_k7,
            "fp_k3": m3["fp_rate"],
            "leaked_k2": m2["leaked_before_first_detection"],
            "detect_k2": m2["detection_rate"],
            "time_ms_k7": time_ms,
            "counter_bits": d * w * 32,
            "peak_ram_kib_k7": peak / 1024.0,
            "N_k7": n_by_w[W],
            "bound_eps_n": (math.e / w) * n_by_w[W],
        })
    return rows


def write_csv(path, rows) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow({k: f"{r[k]:.6f}" if isinstance(r[k], float) else r[k] for k in COLUMNS})


def _select(rows, **conds):
    return sorted((r for r in rows if all(r[k] == v for k, v in conds.items())),
                  key=lambda r: (r["d"], r["w"], r["tau"]))


def _save(fig, ax, title, path: Path) -> Path:
    ax.set_title(title)
    ax.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path


def make_figures(rows, out_dir) -> List[Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []

    fig, ax = plt.subplots(figsize=(7, 4.5))
    for w in sorted({r["w"] for r in rows}):
        pts = _select(rows, w=w, tau=5, W=1.0)
        ax.plot([r["d"] for r in pts], [r["fp_k7"] for r in pts], marker="o", label=f"w = {w}")
    ax.set_xlabel("d (số hàng băm)")
    ax.set_ylabel("fp_k7 (tỷ lệ gói benign bị gắn cờ)")
    ax.legend()
    paths.append(_save(fig, ax, "Báo nhầm Rℓ1 trên K7 theo d (τ = 5, W = 1.0)",
                       out_dir / "fig_fp_k7_theo_d.png"))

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
    paths.append(_save(fig, ax, "Báo nhầm Rℓ1 trên K7 theo w (d = 5, τ = 5, W = 1.0)",
                       out_dir / "fig_fp_k7_theo_w.png"))

    fig, ax = plt.subplots(figsize=(7, 4.5))
    pts = _select(rows, d=5, w=200, W=1.0)
    ax.plot([r["tau"] for r in pts], [r["leaked_k2"] for r in pts], marker="o")
    ax.set_xlabel("τ (ngưỡng)")
    ax.set_ylabel("leaked_k2 (gói tấn công lọt trước lần phát hiện đầu)")
    ax.set_xticks([r["tau"] for r in pts])
    paths.append(_save(fig, ax, "Gói tấn công K2 lọt theo τ (d = 5, w = 200, W = 1.0)",
                       out_dir / "fig_leaked_k2_theo_tau.png"))
    return paths


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Quét tham số Rℓ1 (d, w, τ, W).")
    ap.add_argument("--data", type=Path, default=ROOT / "data")
    ap.add_argument("--out", type=Path, default=ROOT / "results")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    rows = sweep(args.data)
    write_csv(args.out / "sweep.csv", rows)
    make_figures(rows, args.out)
    print(f"Wrote {len(rows)} configs and 3 figures to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
