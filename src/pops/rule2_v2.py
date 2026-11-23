"""Rℓ2 v2 (biến thể cải tiến): chặn mảnh sau đến TRƯỚC mảnh đầu (dấu hiệu của S_Frag).

Baseline (rule2.py) truncate hoặc hủy mọi gói phân mảnh, kể cả hợp lệ (K4).
Biến thể này chỉ hủy mảnh sau khi chưa thấy mảnh đầu cùng (src, dst, ipid) trong vòng timeout.
"""
from typing import Dict, Optional, Tuple

from pops.types import Action, DnsEvent, Verdict


class Rule2V2:
    def __init__(self, timeout: float = 30.0):   # [GIẢ ĐỊNH] timeout = 30 giây
        self.timeout = timeout
        self.first_seen: Dict[Tuple[bytes, bytes, bytes], float] = {}
        self._last_prune: Optional[float] = None
        self.max_table = 0    # kích thước lớn nhất của bảng trạng thái (đo cho trade-off)

    @staticmethod
    def _key(raw: bytes) -> Tuple[bytes, bytes, bytes]:
        # (src, dst, ipid) đọc trực tiếp từ IPv4 header
        return (raw[12:16], raw[16:20], raw[4:6])

    def _prune(self, now: float) -> None:
        if self._last_prune is None or now - self._last_prune >= self.timeout:
            cutoff = now - self.timeout
            for k in [k for k, t in self.first_seen.items() if t < cutoff]:
                del self.first_seen[k]
            self._last_prune = now

    def check(self, ev: DnsEvent) -> Optional[Verdict]:
        if ev.frag_offset == 0 and not ev.mf:      # gói không phân mảnh
            return None
        key = self._key(ev.raw)
        self._prune(ev.ts)
        if ev.frag_offset == 0 and ev.mf:          # mảnh đầu
            self.first_seen[key] = ev.ts
            self.max_table = max(self.max_table, len(self.first_seen))
            return None
        # mảnh sau: đúng thứ tự nếu đã có mảnh đầu cùng key trong timeout
        t = self.first_seen.get(key)
        if t is not None and ev.ts - t <= self.timeout:
            return None
        return Verdict(Action.DROP, "R2", "later fragment before first fragment")
