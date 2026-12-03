"""Rℓ1 v2: đếm bộ (qname, dport, txid) khác nhau trong mỗi cửa sổ W."""
from typing import Optional, Set, Tuple

from pops.cms import CountMinSketch
from pops.types import Action, Config, DnsEvent, Verdict


class Rule1V2:
    def __init__(self, cfg: Config):
        self.tau = cfg.tau
        self.window = cfg.window
        self.cms = CountMinSketch(cfg.cms_d, cfg.cms_w, cfg.seed)
        self.seen: Set[Tuple[str, int, int]] = set()
        self.t0: Optional[float] = None
        self.max_seen = 0   # chỉ dùng để đo (tools/measure_variants.py)

    def check(self, ev: DnsEvent) -> Optional[Verdict]:
        if ev.qname is None or ev.dport is None or ev.txid is None:
            return None
        if self.t0 is None:
            self.t0 = ev.ts
        if ev.ts - self.t0 >= self.window:  # [GIẢ ĐỊNH] reset giống baseline
            self.cms.reset()
            self.seen.clear()
            self.t0 = ev.ts
        key = (ev.qname, ev.dport, ev.txid)
        if key in self.seen:
            return None
        self.seen.add(key)
        self.max_seen = max(self.max_seen, len(self.seen))
        qkey = f"{ev.qname}|{ev.dport}"
        self.cms.add(qkey)
        if self.cms.estimate(qkey) > self.tau:
            return Verdict(Action.TRUNCATE, "R1", "distinct txid per query > tau")
        return None
