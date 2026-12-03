"""Rℓ1 baseline: đếm qname bằng CMS trong cửa sổ W (Alg. 2)."""
from typing import Optional

from pops.cms import CountMinSketch
from pops.types import Action, Config, DnsEvent, Verdict


class Rule1:
    def __init__(self, cfg: Config):
        self.tau = cfg.tau
        self.window = cfg.window
        self.cms = CountMinSketch(cfg.cms_d, cfg.cms_w, cfg.seed)
        self.t0: Optional[float] = None

    def check(self, ev: DnsEvent) -> Optional[Verdict]:
        if ev.qname is None:
            return None
        if self.t0 is None:
            self.t0 = ev.ts
        if ev.ts - self.t0 >= self.window:  # [GIẢ ĐỊNH] reset khi đủ cửa sổ W
            self.cms.reset()
            self.t0 = ev.ts
        self.cms.add(ev.qname)
        if self.cms.estimate(ev.qname) > self.tau:  # '>' sau khi Add
            return Verdict(Action.TRUNCATE, "R1", "freq > tau")
        return None
