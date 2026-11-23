from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

class Action(str, Enum):
    FORWARD = "FORWARD"
    TRUNCATE = "TRUNCATE"
    DROP = "DROP"

@dataclass
class Record:
    section: str        # "answer" | "authority" | "additional"
    name: str           # đã chuẩn hoá: chữ thường, bỏ dấu chấm cuối
    rtype: str          # "A", "NS", "CNAME", ...

@dataclass
class DnsEvent:
    pkt_id: int
    ts: float                    # timestamp trong PCAP, không dùng giờ máy
    frag_offset: int             # 0 nếu không phân mảnh
    mf: bool                     # cờ More Fragments
    qname: Optional[str]         # None nếu không parse được (vd. mảnh sau)
    txid: Optional[int]
    dport: Optional[int]
    records: list[Record] = field(default_factory=list)
    raw: bytes = b""             # gói gốc, để mitigation tạo bản sao

@dataclass
class Verdict:
    action: Action
    rule: Optional[str]          # "R1" | "R2" | "R3" | None
    reason: str

@dataclass
class Config:
    tau: int = 5
    window: float = 1.0
    cms_d: int = 5
    cms_w: int = 200
    seed: int = 42
