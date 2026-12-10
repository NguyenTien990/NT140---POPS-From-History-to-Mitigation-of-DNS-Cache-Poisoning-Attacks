"""R3 (Alg. 4): kiểm tra bailiwick bằng EndsWith, chỉ xét tên bản ghi."""
from typing import List, Optional

from pops.types import Action, DnsEvent, Record, Verdict


def examined(ev: DnsEvent) -> List[Record]:
    """Các bản ghi R3 thật sự xét; rỗng nghĩa là R3 không có dữ liệu."""
    if ev.qname is None:
        return []
    # [GIẢ ĐỊNH] OPT là bản ghi giả của EDNS, không phải dữ liệu tên miền (RFC 6891, §6.1.1)
    return [r for r in ev.records if not (r.section == "additional" and r.rtype == "OPT")]


def check(ev: DnsEvent) -> Optional[Verdict]:
    # records đã theo thứ tự answer → authority → additional; dừng ở vi phạm đầu tiên
    for rec in examined(ev):
        if rec.section == "authority":
            ok = ev.qname.endswith(rec.name)     # NS phải là vùng cha của qname
        else:
            ok = rec.name.endswith(ev.qname)     # bản ghi phải là qname hoặc tên con
        if not ok:
            return Verdict(Action.TRUNCATE, "R3", f"{rec.section} {rec.name} out of bailiwick")
    return None
