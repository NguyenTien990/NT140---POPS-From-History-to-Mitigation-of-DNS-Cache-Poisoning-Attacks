"""Pipeline (Alg. 1): Rℓ2 → (DROP thì dừng) → Rℓ1 → Rℓ3; có rule nào khớp thì TRUNCATE.
[GIẢ ĐỊNH] Bài báo không nêu thứ tự áp rule."""
import argparse
import csv
import sys
import time
from pathlib import Path
from typing import List

import yaml
from scapy.layers.inet import IP
from scapy.utils import wrpcap

from pops import metrics, mitigation, rule1, rule1_v2, rule2, rule2_v2, rule3, rule3_v2
from pops.parser import read_pcap
from pops.types import Action, Config, Result, Verdict

VARIANTS = ("baseline", "improved")


def _rules(variant: str, cfg: Config):
    """(Rℓ2, Rℓ1, Rℓ3); rule có trạng thái được tạo mới mỗi lần chạy."""
    if variant == "baseline":
        return rule2.check, rule1.Rule1(cfg).check, rule3.check
    if variant == "improved":
        return rule2_v2.Rule2V2().check, rule1_v2.Rule1V2(cfg).check, rule3_v2.check
    raise ValueError(f"variant không hợp lệ: {variant}")


def process(path, cfg: Config, variant: str = "baseline") -> List[Result]:
    check2, check1, check3 = _rules(variant, cfg)
    results: List[Result] = []
    for ev in read_pcap(path):
        v2 = check2(ev)
        if v2 is not None and v2.action == Action.DROP:
            results.append((ev, v2, None))
            continue
        # Rℓ1 luôn chạy để CMS đếm cả gói đã bị Rℓ2 gắn cờ
        hits = [v for v in (v2, check1(ev), check3(ev)) if v is not None]
        if not hits:
            results.append((ev, Verdict(Action.FORWARD, None, ""), ev.raw))
            continue
        rule, reason = hits[0].rule, "; ".join(v.reason for v in hits)
        try:
            results.append((ev, Verdict(Action.TRUNCATE, rule, reason), mitigation.truncate(ev.raw)))
        except ValueError as exc:   # [GIẢ ĐỊNH] không dựng được gói cắt thì hủy
            results.append((ev, Verdict(Action.DROP, rule, f"{reason}; truncate lỗi: {exc}"), None))
    return results


def load_config(path) -> Config:
    with open(path, encoding="utf-8") as f:
        return Config(**(yaml.safe_load(f) or {}))


def write_verdicts(path, results: List[Result]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["pkt_id", "ts", "qname", "frag_offset", "action", "rule", "reason"])
        for ev, v, _ in results:
            w.writerow([ev.pkt_id, ev.ts, ev.qname or "", ev.frag_offset,
                        v.action.value, v.rule or "", v.reason])


def write_out_pcap(path, results: List[Result]) -> None:
    pkts = []
    for ev, _, out in results:
        if out is not None:
            p = IP(out)
            p.time = ev.ts
            pkts.append(p)
    wrpcap(str(path), pkts)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m pops.pipeline")
    ap.add_argument("pcap")
    ap.add_argument("--config", required=True)
    ap.add_argument("--labels")
    ap.add_argument("--out", default="results")
    ap.add_argument("--variant", choices=VARIANTS, default="baseline")
    args = ap.parse_args(argv)

    cfg = load_config(args.config)
    name = Path(args.pcap).stem + ("" if args.variant == "baseline" else f"_{args.variant}")
    t0 = time.perf_counter()
    results = process(args.pcap, cfg, args.variant)
    elapsed = time.perf_counter() - t0

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    write_verdicts(out_dir / f"{name}_verdicts.csv", results)
    write_out_pcap(out_dir / f"{name}_out.pcap", results)
    if args.labels:
        m = metrics.compute(results, metrics.read_labels(args.labels), elapsed)
        print(metrics.format_line(name, m))
        metrics.write_metrics_csv(out_dir / f"{name}_metrics.csv", name, m, cfg, args.labels)
    return 0


if __name__ == "__main__":
    sys.exit(main())
