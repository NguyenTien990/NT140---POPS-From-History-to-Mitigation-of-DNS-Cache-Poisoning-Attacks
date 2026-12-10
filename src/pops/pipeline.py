"""Pipeline (Alg. 1): R2 → (DROP thì dừng) → R1 → R3; có rule nào khớp thì TRUNCATE.
[GIẢ ĐỊNH] Bài báo không nêu thứ tự áp rule."""
import argparse
import csv
import sys
import time
from pathlib import Path
from typing import List, Optional, Tuple

import yaml
from scapy.layers.inet import IP
from scapy.utils import wrpcap

from pops import metrics, mitigation, rule1, rule2, rule3
from pops.parser import read_pcap
from pops.types import Action, Config, DnsEvent, Result, Verdict


RULES = ("R1", "R2", "R3")


def decide(ev: DnsEvent, r1: rule1.Rule1,
           rules=RULES) -> Tuple[Verdict, Optional[bytes], List[Verdict]]:
    """Quyết định cho một gói, dùng chung cho offline và chạy trực tiếp.
    Trả (verdict, gói đi tiếp hoặc None, các luật đã khớp)."""
    verdict_r2 = rule2.check(ev) if "R2" in rules else None
    if verdict_r2 is not None and verdict_r2.action == Action.DROP:
        return verdict_r2, None, [verdict_r2]
    # R1 luôn chạy để CMS đếm cả gói đã bị R2 gắn cờ
    verdict_r1 = r1.check(ev) if "R1" in rules else None
    verdict_r3 = rule3.check(ev) if "R3" in rules else None
    hits = [v for v in (verdict_r2, verdict_r1, verdict_r3) if v is not None]
    if not hits:
        return Verdict(Action.FORWARD, None, ""), ev.raw, hits
    rule, reason = hits[0].rule, "; ".join(v.reason for v in hits)
    try:
        return Verdict(Action.TRUNCATE, rule, reason), mitigation.truncate(ev.raw), hits
    except ValueError as exc:   # [GIẢ ĐỊNH] không dựng được gói cắt thì hủy
        return Verdict(Action.DROP, rule, f"{reason}; truncate lỗi: {exc}"), None, hits


def process(path, cfg: Config) -> List[Result]:
    r1 = rule1.Rule1(cfg)   # tạo mới mỗi lần chạy vì R1 có trạng thái (CMS)
    results: List[Result] = []
    for ev in read_pcap(path):
        verdict, out, _ = decide(ev, r1)
        results.append((ev, verdict, out))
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
