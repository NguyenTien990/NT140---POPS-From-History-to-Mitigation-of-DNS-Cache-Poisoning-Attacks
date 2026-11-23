"""Rℓ1: đếm tần suất theo qname bằng CMS trong cửa sổ W (baseline bám Alg. 2, xem 02 mục 10)."""
from typing import Dict, Optional

from pops.cms import CountMinSketch
from pops.types import Action, Config, DnsEvent, Verdict


class Rule1:
    def __init__(self, cfg: Config):
        self.tau = cfg.tau
        self.window = cfg.window
        self.cms = CountMinSketch(cfg.cms_d, cfg.cms_w, cfg.seed)
        self.domain_map: Dict[str, bool] = {}
        self.t0: Optional[float] = None

    def check(self, ev: DnsEvent) -> Optional[Verdict]:
        if ev.qname is None:          # mảnh sau, không đếm
            return None
        if self.t0 is None:
            self.t0 = ev.ts
        if ev.ts - self.t0 >= self.window:   # [GIẢ ĐỊNH] reset khi đủ cửa sổ W
            self.cms.reset()
            self.domain_map.clear()
            self.t0 = ev.ts
        self.cms.add(ev.qname)
        if self.cms.estimate(ev.qname) > self.tau:   # dấu '>' theo pseudocode
            self.domain_map[ev.qname] = True
            return Verdict(Action.TRUNCATE, "R1", "freq > tau")
        return None
