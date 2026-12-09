"""Chỉ số đánh giá; chỉ module này đọc nhãn."""
import csv
from typing import Dict, List, Tuple

from scapy.layers.dns import DNS
from scapy.layers.inet import IP, UDP

from pops.types import Action, Config, Result

NA = "NA"


def read_labels(path) -> Dict[int, Tuple[str, str]]:
    with open(path, newline="", encoding="utf-8") as f:
        return {int(r["pkt_id"]): (r["label"], r["scenario"]) for r in csv.DictReader(f)}


def tc_valid(out: bytes) -> bool:
    """Gói cắt parse lại được, TC=1 và AN=NS=AR=0."""
    try:
        dns = DNS(bytes(IP(out)[UDP].payload))
        return dns.tc == 1 and dns.ancount == dns.nscount == dns.arcount == 0
    except Exception:
        return False


def _ratio(num: int, den: int):
    return NA if den == 0 else num / den


def compute(results: List[Result], labels: Dict[int, Tuple[str, str]], elapsed_s: float) -> Dict[str, object]:
    count = {a: 0 for a in Action}
    benign = benign_flag = attack = attack_flag = tc_ok = 0
    first_detect = None
    attack_fwd: List[int] = []

    for ev, v, out in results:
        if ev.pkt_id not in labels:
            raise ValueError(f"thiếu nhãn cho pkt_id {ev.pkt_id}")
        label = labels[ev.pkt_id][0]
        flagged = v.action != Action.FORWARD
        count[v.action] += 1
        if v.action == Action.TRUNCATE and out is not None and tc_valid(out):
            tc_ok += 1
        if label == "benign":
            benign += 1
            benign_flag += flagged
        elif label == "attack":
            attack += 1
            if not flagged:
                attack_fwd.append(ev.pkt_id)
            else:
                attack_flag += 1
                if first_detect is None:
                    first_detect = ev.pkt_id
        else:
            raise ValueError(f"nhãn không hợp lệ: {label}")

    if attack == 0:
        leaked = NA
    elif first_detect is None:
        leaked = len(attack_fwd)   # [GIẢ ĐỊNH] chưa phát hiện lần nào: mọi gói tấn công đều lọt
    else:
        leaked = sum(i < first_detect for i in attack_fwd)

    return {
        "packets": len(results),
        "forward": count[Action.FORWARD],
        "truncate": count[Action.TRUNCATE],
        "drop": count[Action.DROP],
        "benign": benign,
        "attack": attack,
        "fp_rate": _ratio(benign_flag, benign),
        "detection_rate": _ratio(attack_flag, attack),
        "leaked_before_first_detection": leaked,
        "attack_forwarded": NA if attack == 0 else len(attack_fwd),
        "throughput_pps": NA if elapsed_s <= 0 else len(results) / elapsed_s,
        "tc_valid_rate": _ratio(tc_ok, count[Action.TRUNCATE]),
    }


def _fmt(x, digits: int = 4) -> str:
    return x if isinstance(x, str) else f"{x:.{digits}f}"


def format_line(name: str, m: Dict[str, object]) -> str:
    return (f"{name}: packets={m['packets']} FORWARD={m['forward']} TRUNCATE={m['truncate']} "
            f"DROP={m['drop']} fp={_fmt(m['fp_rate'])} detection={_fmt(m['detection_rate'])} "
            f"leaked={m['leaked_before_first_detection']} attack_forwarded={m['attack_forwarded']}")


def write_metrics_csv(path, name: str, m: Dict[str, object], cfg: Config, labels_path) -> None:
    rows = [("scenario", name), ("labels_file", str(labels_path))]
    rows += [(k, v if isinstance(v, int) else _fmt(v, 1 if k == "throughput_pps" else 4))
             for k, v in m.items()]
    rows += [("tau", cfg.tau), ("window", cfg.window), ("cms_d", cfg.cms_d),
             ("cms_w", cfg.cms_w), ("seed", cfg.seed)]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["key", "value"])
        w.writerows(rows)
