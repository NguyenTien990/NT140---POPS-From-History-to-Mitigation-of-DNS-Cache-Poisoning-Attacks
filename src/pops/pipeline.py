"""Pipeline (Alg. 1): R2 → (DROP thì dừng) → R1 → R3; có rule nào khớp thì TRUNCATE.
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

from pops import metrics, mitigation, rule1, rule2, rule3
from pops.parser import read_pcap
from pops.types import Action, Config, Result, Verdict


def process(path, cfg: Config) -> List[Result]:
    r1 = rule1.Rule1(cfg)   # tạo mới mỗi lần chạy vì R1 có trạng thái (CMS)
    results: List[Result] = []
    for ev in read_pcap(path):
        v2 = rule2.check(ev)
        if v2 is not None and v2.action == Action.DROP:
            results.append((ev, v2, None))
            continue
        # R1 luôn chạy để CMS đếm cả gói đã bị R2 gắn cờ
        hits = [v for v in (v2, r1.check(ev), rule3.check(ev)) if v is not None]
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
    args = ap.parse_args(argv)

    cfg = load_config(args.config)
    name = Path(args.pcap).stem
    t0 = time.perf_counter()
    results = process(args.pcap, cfg)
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
