"""Kiểu dữ liệu dùng chung."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Tuple


class Action(str, Enum):
    FORWARD = "FORWARD"
    TRUNCATE = "TRUNCATE"
    DROP = "DROP"


@dataclass
class Record:
    section: str        # "answer" | "authority" | "additional"
    name: str           # chữ thường, bỏ dấu chấm cuối
    rtype: str


@dataclass
class DnsEvent:
    pkt_id: int                  # vị trí gói trong file PCAP
    ts: float                    # timestamp trong PCAP
    frag_offset: int
    mf: bool
    qname: Optional[str]         # None với mảnh sau
    txid: Optional[int]
    dport: Optional[int]
    records: list[Record] = field(default_factory=list)
    raw: bytes = b""             # gói IP gốc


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


Result = Tuple[DnsEvent, Verdict, Optional[bytes]]   # bytes = gói ra khỏi POPS, None nếu DROP
