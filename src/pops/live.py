"""POPS chạy trực tiếp: nhận gói từ NFQUEUE, quyết định bằng pipeline.decide, ghi log JSON mỗi gói.

Biến môi trường:
  POPS_RULES  luật được bật, mặc định "R1,R2,R3"
  POPS_MODE   "pops" (mặc định); "pass" cho qua nguyên gói, "drop" hủy mọi gói. Hai chế độ sau
              chỉ dùng cho thí nghiệm đối chứng.
  POPS_LOG    file log, mặc định /lab/pops.jsonl
"""
import json
import os
import time
from pathlib import Path
from typing import Optional, Tuple

from scapy.layers.inet import IP, UDP

from pops import pipeline, rule1, rule3
from pops.parser import event_from_packet
from pops.types import Config

MODES = ("pops", "pass", "drop")
PID_FILE = Path("/tmp/pops.pid")


def _describe(raw: bytes) -> dict:
    """Thông tin IP và DNS của một gói, để ghi log."""
    ip = IP(raw)
    info = {"src": ip.src, "dst": ip.dst, "ipid": ip.id, "len": len(raw),
            "mf": int(bool(ip.flags.MF)), "offset": ip.frag * 8}
    if ip.frag == 0:
        dns = raw[ip.ihl * 4 + 8:]
        if len(dns) >= 12:
            info.update(txid=int.from_bytes(dns[:2], "big"), tc=dns[2] >> 1 & 1)
    return info


class LivePops:
    def __init__(self, cfg: Config, rules=pipeline.RULES, mode: str = "pops"):
        if mode not in MODES:
            raise ValueError(f"POPS_MODE không hợp lệ: {mode}")
        self.r1 = rule1.Rule1(cfg)   # giữ trạng thái suốt lượt chạy
        self.rules, self.mode, self.count = tuple(rules), mode, 0

    def handle(self, raw: bytes, ts: float) -> Tuple[Optional[bytes], dict]:
        """Trả (gói cần chuyển tiếp hoặc None nếu hủy, bản ghi log)."""
        pkt = IP(raw)
        pkt.time = ts
        ev = event_from_packet(self.count, pkt)
        record = {"n": self.count, "mode": self.mode, "rules": list(self.rules), "in": _describe(raw)}
        self.count += 1

        if ev is None:
            # [GIẢ ĐỊNH] UDP không phải từ cổng 53 thì cho qua; từ cổng 53 mà không đọc được thì hủy
            drop = pkt.haslayer(UDP) and pkt[UDP].sport == 53
            out = None if drop else raw
            record.update(action="DROP" if drop else "FORWARD", reason="không đọc được response")
        else:
            verdict, out, hits = pipeline.decide(ev, self.r1, self.rules)
            record.update(action=verdict.action.value, reason=verdict.reason, qname=ev.qname,
                          records=[[r.section, r.name, r.rtype] for r in ev.records],
                          matched=[h.rule for h in hits])
            if "R1" in self.rules and ev.qname is not None:   # mảnh sau không có qname
                record["r1"] = {"count": self.r1.cms.estimate(ev.qname),
                                "window_ms": round((ev.ts - self.r1.t0) * 1000, 1)}
            if "R3" in self.rules:
                hit = next((h.reason for h in hits if h.rule == "R3"), None)
                record["r3"] = hit or ("pass" if rule3.examined(ev) else "no_data")
            if out is ev.raw:
                out = raw    # chuyển tiếp đúng từng byte đã nhận

        record["applied"] = record["action"]
        if self.mode == "pass":
            out, record["applied"] = raw, "FORWARD"
        elif self.mode == "drop":
            out, record["applied"] = None, "DROP"
        if out is not None:
            record["out"] = _describe(out)
        return out, record


def _summary(record: dict) -> str:
    i = record["in"]
    return (f"#{record['n']} {i['src']}->{i['dst']} ipid={i['ipid']} MF={i['mf']} off={i['offset']} "
            f"qname={record.get('qname')} => {record['action']} {record.get('reason', '')}"
            f"{'' if record['mode'] == 'pops' else ' [mode=' + record['mode'] + ']'}")


def main() -> None:
    from netfilterqueue import NetfilterQueue   # chỉ có trong ảnh lab

    cfg = pipeline.load_config(os.environ.get("POPS_CONFIG", "config.yaml"))
    rules = [r.strip() for r in os.environ.get("POPS_RULES", ",".join(pipeline.RULES)).split(",") if r.strip()]
    live = LivePops(cfg, rules, os.environ.get("POPS_MODE", "pops"))
    log = open(os.environ.get("POPS_LOG", "/lab/pops.jsonl"), "a", encoding="utf-8")

    def callback(packet):
        raw = packet.get_payload()
        try:
            out, record = live.handle(raw, time.monotonic())
        except Exception as exc:   # lỗi bất ngờ: hủy gói, không cho qua mà chưa kiểm
            out, record = None, {"n": live.count, "mode": live.mode, "in": {}, "action": "DROP",
                                 "reason": f"lỗi: {exc}"}
        record["time"] = time.time()
        log.write(json.dumps(record, ensure_ascii=False) + "\n")
        log.flush()
        print(_summary(record) if record["in"] else record["reason"], flush=True)
        if out is None:
            packet.drop()
        else:
            if out != raw:
                packet.set_payload(out)
            packet.accept()

    queue = NetfilterQueue()
    queue.bind(0, callback)
    PID_FILE.write_text(str(os.getpid()))
    print(f"POPS sẵn sàng: queue 0, rules={','.join(live.rules)}, mode={live.mode}", flush=True)
    queue.run()


if __name__ == "__main__":
    main()
