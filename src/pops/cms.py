"""Count-Min Sketch với băm blake2b + họ pairwise (xem 02-dac-ta-CountMinSketch.md, mục 8-9)."""
import random
from hashlib import blake2b

P = (1 << 61) - 1


class CountMinSketch:
    def __init__(self, d: int, w: int, seed: int = 42, max_count: int = 2**32 - 1):
        if d <= 0 or w <= 0:
            raise ValueError("d và w phải > 0")
        self.d, self.w, self.max_count = d, w, max_count
        rng = random.Random(seed)
        self.ab = [(rng.randrange(1, P), rng.randrange(0, P)) for _ in range(d)]
        self.C = [[0] * w for _ in range(d)]

    @staticmethod
    def _to_int(key: str) -> int:
        return int.from_bytes(blake2b(key.encode(), digest_size=8).digest(), "big")

    def _idx(self, i: int, x: int) -> int:
        a, b = self.ab[i]
        return ((a * x + b) % P) % self.w

    def add(self, key: str, delta: int = 1) -> None:
        if delta < 0:
            raise ValueError("CMS chỉ hỗ trợ cộng")
        x = self._to_int(key)
        for i in range(self.d):
            j = self._idx(i, x)
            self.C[i][j] = min(self.C[i][j] + delta, self.max_count)  # bão hoà, không tràn

    def estimate(self, key: str) -> int:
        x = self._to_int(key)
        return min(self.C[i][self._idx(i, x)] for i in range(self.d))

    def reset(self) -> None:
        for row in self.C:
            for j in range(self.w):
                row[j] = 0
