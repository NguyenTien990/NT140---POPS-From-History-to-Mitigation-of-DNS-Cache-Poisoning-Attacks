"""Rℓ2: chặn fragment IP. Mảnh đầu (offset 0, MF=1) → TRUNCATE; mảnh sau (offset > 0) → DROP."""
from typing import Optional

from pops.types import Action, DnsEvent, Verdict


def check(ev: DnsEvent) -> Optional[Verdict]:
    if ev.frag_offset > 0:
        return Verdict(Action.DROP, "R2", "later fragment")
    if ev.frag_offset == 0 and ev.mf:
        return Verdict(Action.TRUNCATE, "R2", "first fragment")
    return None
