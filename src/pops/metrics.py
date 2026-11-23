"""Metrics đánh giá. Chỉ module này đọc nhãn; rule và pipeline không đọc nhãn."""
import csv
from typing import Dict, List, Optional, Tuple

from scapy.layers.dns import DNS
from scapy.layers.inet import IP, UDP

from pops.types import Action, Config, DnsEvent, Verdict

BENIGN, ATTACK = "benign", "attack"
NA = "NA"

Result = Tuple[DnsEvent, Verdict, Optional[bytes]]


def read_labels(path) -> Dict[int, Tuple[str, str]]:
    with open(path, newline="", encoding="utf-8") as f:
        return {int(r["pkt_id"]): (r["label"], r["scenario"]) for r in csv.DictReader(f)}


def tc_valid(out: bytes) -> bool:
    """Bản TRUNCATE parse lại được, TC=1, ANCOUNT = NSCOUNT = ARCOUNT = 0."""
    try:
        dns = DNS(bytes(IP(out)[UDP].payload))
        return dns.tc == 1 and dns.ancount == 0 and dns.nscount == 0 and dns.arcount == 0
    except Exception:
        return False


def _ratio(num: int, den: int):
    return NA if den == 0 else num / den


def compute(results: List[Result], labels: Dict[int, Tuple[str, str]], elapsed_s: float) -> Dict[str, object]:
    benign_total = benign_flag = attack_total = attack_flag = 0
    n_forward = n_truncate = n_drop = n_truncate_valid = 0
    first_detect = None
    attack_forward_ids: List[int] = []

    for ev, v, out in results:
        if ev.pkt_id not in labels:
            raise ValueError(f"thiếu nhãn cho pkt_id {ev.pkt_id}")
        label = labels[ev.pkt_id][0]
        flagged = v.action != Action.FORWARD

        if v.action == Action.FORWARD:
            n_forward += 1
        elif v.action == Action.DROP:
            n_drop += 1
        else:
            n_truncate += 1
            if out is not None and tc_valid(out):
                n_truncate_valid += 1

        if label == BENIGN:
            benign_total += 1
            benign_flag += int(flagged)
        elif label == ATTACK:
            attack_total += 1
            if flagged:
                attack_flag += 1
                if first_detect is None:
                    first_detect = ev.pkt_id
            else:
                attack_forward_ids.append(ev.pkt_id)
        else:
            raise ValueError(f"nhãn không hợp lệ: {label}")

    if attack_total == 0:
        leaked = NA
    elif first_detect is None:
        leaked = len(attack_forward_ids)   # [GIẢ ĐỊNH] không có gói tấn công nào bị gắn cờ: mọi gói tấn công đều lọt
    else:
        leaked = sum(1 for i in attack_forward_ids if i < first_detect)

    # Mọi gói tấn công FORWARD, ở bất kỳ vị trí nào (không chỉ trước lần phát hiện đầu tiên).
    attack_forwarded = NA if attack_total == 0 else len(attack_forward_ids)

    throughput = NA if elapsed_s <= 0 else len(results) / elapsed_s

    return {
        "packets": len(results),
        "forward": n_forward,
        "truncate": n_truncate,
        "drop": n_drop,
        "benign": benign_total,
        "attack": attack_total,
        "fp_rate": _ratio(benign_flag, benign_total),
        "detection_rate": _ratio(attack_flag, attack_total),
        "leaked_before_first_detection": leaked,
        "attack_forwarded": attack_forwarded,
        "throughput_pps": throughput,
        "tc_valid_rate": _ratio(n_truncate_valid, n_truncate),
    }


def _fmt(x, digits: int = 4) -> str:
    if isinstance(x, str):
        return x
    return f"{x:.{digits}f}"


def format_row(name: str, m: Dict[str, object]) -> str:
    return " | ".join([
        name, str(m["packets"]), str(m["forward"]), str(m["truncate"]), str(m["drop"]),
        _fmt(m["fp_rate"]), _fmt(m["detection_rate"]),
        str(m["leaked_before_first_detection"]), str(m["attack_forwarded"]),
        _fmt(m["tc_valid_rate"]),
    ])


def format_table(name: str, m: Dict[str, object]) -> str:
    header = ("scenario | packets | FORWARD | TRUNCATE | DROP | fp_rate | "
              "detection_rate | leaked | attack_forwarded | tc_valid_rate")
    return f"{header}\n{format_row(name, m)}\nthroughput_pps = {_fmt(m['throughput_pps'], 1)}"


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
