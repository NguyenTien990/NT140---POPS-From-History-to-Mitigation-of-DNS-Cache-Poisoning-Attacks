"""Rℓ2 baseline: mảnh đầu → TRUNCATE, mảnh sau → DROP."""
from typing import Optional

from pops.types import Action, DnsEvent, Verdict


def check(ev: DnsEvent) -> Optional[Verdict]:
    if ev.frag_offset > 0:
        return Verdict(Action.DROP, "R2", "later fragment")
    if ev.mf:
        return Verdict(Action.TRUNCATE, "R2", "first fragment")
    return None
