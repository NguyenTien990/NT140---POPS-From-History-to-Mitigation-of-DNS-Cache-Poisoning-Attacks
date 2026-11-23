"""Rℓ3: kiểm tra out-of-bailiwick theo đúng Algorithm 4 (EndsWith thuần, không sửa cho đúng hơn)."""
from typing import Optional

from pops.types import Action, DnsEvent, Verdict


def is_within_bailiwick(domain: str, origin: str) -> bool:
    return domain.endswith(origin)      # EndsWith thuần, như bài báo


def check(ev: DnsEvent) -> Optional[Verdict]:
    if ev.qname is None:
        return None
    # Duyệt theo thứ tự answer → authority → additional, dừng ở bản ghi vi phạm đầu tiên.
    for section in ("answer", "authority", "additional"):
        for rec in ev.records:
            if rec.section != section:
                continue
            if section == "authority":
                violated = not is_within_bailiwick(ev.qname, rec.name)
            else:  # answer, additional
                violated = not is_within_bailiwick(rec.name, ev.qname)
            if violated:
                return Verdict(Action.TRUNCATE, "R3",
                               f"{rec.section} {rec.name} out of bailiwick")
    return None
