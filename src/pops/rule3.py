"""Rℓ3 baseline (Alg. 4): kiểm tra bailiwick bằng EndsWith, chỉ xét tên bản ghi."""
from typing import Optional

from pops.types import Action, DnsEvent, Verdict


def check(ev: DnsEvent) -> Optional[Verdict]:
    if ev.qname is None:
        return None
    # records đã theo thứ tự answer → authority → additional; dừng ở vi phạm đầu tiên
    for rec in ev.records:
        if rec.section == "authority":
            ok = ev.qname.endswith(rec.name)     # NS phải là vùng cha của qname
        else:
            ok = rec.name.endswith(ev.qname)     # bản ghi phải là qname hoặc tên con
        if not ok:
            return Verdict(Action.TRUNCATE, "R3", f"{rec.section} {rec.name} out of bailiwick")
    return None
