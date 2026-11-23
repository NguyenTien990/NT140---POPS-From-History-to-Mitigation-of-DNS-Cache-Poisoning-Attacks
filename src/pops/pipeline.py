"""Pipeline POPS: Algorithm 1 + quy ước thứ tự của nhóm [GIẢ ĐỊNH].

Thứ tự: Rℓ2 trước; nếu DROP thì dừng. Sau đó luôn gọi Rℓ1 (để CMS đếm đủ) và Rℓ3.
Có rule TRUNCATE → rule đầu tiên theo thứ tự R2, R1, R3 là rule của verdict; lý do nối bằng "; ".
CLI: python -m pops.pipeline <pcap> --config config.yaml [--labels <csv>] [--out results/]
"""
import argparse
import csv
import sys
import time
from pathlib import Path
from typing import List, Optional, Tuple

import yaml
from scapy.layers.inet import IP
from scapy.utils import wrpcap

from pops import mitigation, rule1, rule1_v2, rule2, rule2_v2, rule3, rule3_v2
from pops.parser import read_pcap
from pops.types import Action, Config, DnsEvent, Verdict

Result = Tuple[DnsEvent, Verdict, Optional[bytes]]
VARIANTS = ("baseline", "improved")


def _components(variant: str, cfg: Config):
    """Trả (Rℓ2, Rℓ1, Rℓ3) của biến thể. Rule có trạng thái được tạo mới cho mỗi lần chạy."""
    if variant == "baseline":
        return rule2.check, rule1.Rule1(cfg).check, rule3.check
    if variant == "improved":
        return rule2_v2.Rule2V2().check, rule1_v2.Rule1V2(cfg).check, rule3_v2.check
    raise ValueError(f"variant không hợp lệ: {variant}")


def _process(path, cfg: Config, variant: str = "baseline") -> List[Result]:
    check2, check1, check3 = _components(variant, cfg)
    results: List[Result] = []
    for ev in read_pcap(path):
        v2 = check2(ev)
        if v2 is not None and v2.action == Action.DROP:
            results.append((ev, v2, None))
            continue

        v1 = check1(ev)
        v3 = check3(ev)
        hits = [v for v in (v2, v1, v3) if v is not None and v.action == Action.TRUNCATE]
        if not hits:
            results.append((ev, Verdict(Action.FORWARD, None, ""), ev.raw))
            continue

        rule = hits[0].rule
        reason = "; ".join(v.reason for v in hits)
        try:
            out = mitigation.truncate(ev.raw)
        except ValueError as exc:
            # [GIẢ ĐỊNH] gói bị gắn cờ nhưng không dựng được bản TRUNCATE → DROP, không forward.
            results.append((ev, Verdict(Action.DROP, rule, f"{reason}; truncate lỗi: {exc}"), None))
            continue
        results.append((ev, Verdict(Action.TRUNCATE, rule, reason), out))
    return results


def run(path, cfg: Config) -> List[Tuple[DnsEvent, Verdict]]:
    return [(ev, v) for ev, v, _ in _process(path, cfg)]


def load_config(path) -> Config:
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return Config(**data)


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
        if out is None:      # DROP: không ghi ra
            continue
        p = IP(out)          # FORWARD: gói nguyên; TRUNCATE: bản đã sửa
        p.time = ev.ts
        pkts.append(p)
    wrpcap(str(path), pkts)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m pops.pipeline")
    ap.add_argument("pcap")
    ap.add_argument("--config", required=True)
    ap.add_argument("--labels", default=None)
    ap.add_argument("--out", default="results")
    ap.add_argument("--variant", choices=VARIANTS, default="baseline")
    args = ap.parse_args(argv)

    cfg = load_config(args.config)
    name = Path(args.pcap).stem
    suffix = "" if args.variant == "baseline" else f"_{args.variant}"   # ví dụ k8_improved_verdicts.csv
    t0 = time.perf_counter()
    results = _process(args.pcap, cfg, args.variant)
    elapsed = time.perf_counter() - t0

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    write_verdicts(out_dir / f"{name}{suffix}_verdicts.csv", results)
    write_out_pcap(out_dir / f"{name}{suffix}_out.pcap", results)

    if args.labels:
        from pops import metrics   # chỉ metrics đọc nhãn
        labels = metrics.read_labels(args.labels)
        m = metrics.compute(results, labels, elapsed)
        print(metrics.format_table(f"{name}{suffix}", m))
        metrics.write_metrics_csv(out_dir / f"{name}{suffix}_metrics.csv", f"{name}{suffix}", m, cfg, args.labels)
    return 0


if __name__ == "__main__":
    sys.exit(main())
