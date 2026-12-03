"""Rℓ2 v2: mảnh sau đến trước mảnh đầu cùng (src, dst, ipid) bị DROP."""
from typing import Dict, Optional, Tuple

from pops.types import Action, DnsEvent, Verdict


class Rule2V2:
    def __init__(self, timeout: float = 30.0):  # [GIẢ ĐỊNH] timeout = 30 giây
        self.timeout = timeout
        self.first_seen: Dict[Tuple[bytes, bytes, bytes], float] = {}
        self._last_prune: Optional[float] = None
        self.max_table = 0  # chỉ dùng để đo (tools/measure_variants.py)

    @staticmethod
    def _key(raw: bytes) -> Tuple[bytes, bytes, bytes]:
        return (raw[12:16], raw[16:20], raw[4:6])

    def _prune(self, now: float) -> None:
        if self._last_prune is None or now - self._last_prune >= self.timeout:
            cutoff = now - self.timeout
            for k in [k for k, t in self.first_seen.items() if t < cutoff]:
                del self.first_seen[k]
            self._last_prune = now

    def check(self, ev: DnsEvent) -> Optional[Verdict]:
        if ev.frag_offset == 0 and not ev.mf:
            return None
        key = self._key(ev.raw)
        self._prune(ev.ts)
        if ev.frag_offset == 0 and ev.mf:
            self.first_seen[key] = ev.ts
            self.max_table = max(self.max_table, len(self.first_seen))
            return None
        t = self.first_seen.get(key)
        if t is not None and ev.ts - t <= self.timeout:
            return None
        return Verdict(Action.DROP, "R2", "later fragment before first fragment")
