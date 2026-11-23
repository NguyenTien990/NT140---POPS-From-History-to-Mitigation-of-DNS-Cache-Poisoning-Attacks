"""Sinh dữ liệu tổng hợp K1..K6: chỉ GHI file PCAP và nhãn, không đưa gói nào ra mạng.

Đặc tả: 6 kịch bản K1–K6 trong kế hoạch nhóm (../00-ke-hoach-phan-cong.md, mục 5).
Tính tái lập: random.Random(42), pkt.time gán cố định, IP id / TXID / DNS id đặt tường minh.
"""
import argparse
import csv
import random
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, UDP, fragment
from scapy.utils import wrpcap

SEED = 42
NS_IP = "192.0.2.53"
RESOLVER_IP = "198.51.100.10"
FAKE_IP = "203.0.113.66"
DPORT = 33333
BENIGN, ATTACK = "benign", "attack"
SCENARIO_GAP = 20.0   # K6: mỗi kịch bản dời thêm 20 giây so với kịch bản trước


def _a(name, ip):
    return DNSRR(rrname=name, type="A", rdata=ip, ttl=300)


def _ns(name, target):
    return DNSRR(rrname=name, type="NS", rdata=target, ttl=300)


def _response(rng, qname, an=(), ns=(), ar=(), txid=None, ip_id=None, dport=DPORT):
    """Response chuẩn: IP(192.0.2.53 → 198.51.100.10) / UDP(53 → dport) / DNS."""
    if txid is None:
        txid = rng.randrange(65536)
    if ip_id is None:
        ip_id = rng.randrange(65536)
    return (IP(src=NS_IP, dst=RESOLVER_IP, id=ip_id) /
            UDP(sport=53, dport=dport) /
            DNS(id=txid, qr=1, aa=1, qd=[DNSQR(qname=qname, qtype="A")],
                an=list(an), ns=list(ns), ar=list(ar)))


def _big_response(rng, name, ip_id=None, answer_ip=None):
    """Response lớn: 20 bản ghi A, đủ để cắt thành nhiều mảnh.
    answer_ip: nếu có thì mọi bản ghi A trỏ vào IP đó (dùng cho mảnh giả)."""
    if answer_ip is None:
        an = [_a(name, f"192.0.2.{100 + i}") for i in range(20)]
    else:
        an = [_a(name, answer_ip) for _ in range(20)]
    return _response(rng, name, an=an, ip_id=ip_id)


def _k1(rng, t0):
    # 200 response cho 50 tên, rải đều trong 10 giây; mỗi tên cách nhau 2,5 giây.
    out = []
    for j in range(50):
        name = f"benign{j + 1:02d}.example.com"
        for k in range(4):
            i = k * 50 + j
            out.append((t0 + i * 0.05, _response(rng, name, an=[_a(name, "192.0.2.80")]), BENIGN))
    return out


def _k2(rng, t0):
    # 300 response tấn công cho www.example.com trong 0,5 giây, TXID khác nhau,
    # xen 50 response benign của tên khác.
    out = []
    txids = rng.sample(range(65536), 300)
    for i in range(300):
        pkt = _response(rng, "www.example.com", an=[_a("www.example.com", FAKE_IP)], txid=txids[i])
        out.append((t0 + i * (0.5 / 300), pkt, ATTACK))
    for m in range(50):
        name = f"other{m + 1:02d}.example.com"
        out.append((t0 + (m + 0.5) * (0.5 / 50), _response(rng, name, an=[_a(name, "192.0.2.80")]), BENIGN))
    return out


def _k3(rng, t0):
    # popular.example.com: 20 response hợp lệ trong 1 giây, xen 30 response benign tên khác.
    out = []
    for i in range(20):
        pkt = _response(rng, "popular.example.com", an=[_a("popular.example.com", "192.0.2.81")])
        out.append((t0 + i * 0.05, pkt, BENIGN))
    for m in range(30):
        name = f"other{m + 1:02d}.example.com"
        out.append((t0 + (m + 0.5) * 0.03, _response(rng, name, an=[_a(name, "192.0.2.80")]), BENIGN))
    return out


def _k4(rng, t0):
    out = []
    # 20 response không phân mảnh (benign)
    for i in range(20):
        name = f"nofrag{i + 1:02d}.example.com"
        out.append((t0 + i * 0.05, _response(rng, name, an=[_a(name, "192.0.2.82")]), BENIGN))
    # 20 response lớn, cắt bằng fragment(fragsize=256), giữ đủ mảnh (benign)
    for i in range(20):
        frags = fragment(_big_response(rng, f"big{i + 1:02d}.example.com"), fragsize=256)
        for j, frag in enumerate(frags):
            out.append((t0 + 1.0 + i * 0.1 + j * 0.01, frag, BENIGN))
    # 20 mảnh sau đứng một mình (bỏ mảnh đầu) (attack)
    for i in range(20):
        frags = fragment(_big_response(rng, f"spoof{i + 1:02d}.example.com"), fragsize=256)
        out.append((t0 + 3.0 + i * 0.05, frags[1], ATTACK))
    return out


def _k5(rng, t0):
    groups = []
    for _ in range(30):   # benign: answer + authority hợp lệ
        groups.append(("www.example.com",
                       dict(an=[_a("www.example.com", "192.0.2.80")],
                            ns=[_ns("example.com", "ns1.example.com")]), BENIGN))
    for _ in range(10):   # attack: example.net hỏi, additional bank.com
        groups.append(("example.net", dict(ar=[_a("bank.com", FAKE_IP)]), ATTACK))
    for _ in range(10):   # benign: glue ns1.example.com (Alg. 4 báo nhầm)
        groups.append(("www.example.com", dict(ar=[_a("ns1.example.com", NS_IP)]), BENIGN))
    for _ in range(5):    # attack: example.com hỏi, answer evilexample.com
        groups.append(("example.com", dict(an=[_a("evilexample.com", FAKE_IP)]), ATTACK))
    return [(t0 + n * 0.25, _response(rng, qname, **kw), label)
            for n, (qname, kw, label) in enumerate(groups)]


def _k7(rng, t0):
    # Tải benign lớn: 1000 response/giây trong 5 giây; mỗi giây mỗi tên đúng 1 lần.
    # Chỉ dùng cho quét tham số, KHÔNG đưa vào K6.
    out = []
    names = [f"load{n:04d}.example.com" for n in range(1, 1001)]
    for sec in range(5):
        order = list(range(1000))
        rng.shuffle(order)                       # thứ tự trong giây xáo bằng random.Random(42)
        for pos, idx in enumerate(order):
            name = names[idx]
            ts = t0 + sec + pos / 1000.0         # rải đều trong giây
            out.append((ts, _response(rng, name, an=[_a(name, "192.0.2.84")]), BENIGN))
    return out


def _k8(rng, t0):
    # Rℓ1 với dport ngẫu nhiên: 20 response hợp lệ cho popular.example.com trong 1 giây,
    # mỗi response một dport ngẫu nhiên (1024–65535), TXID khác nhau;
    # xen 300 response tấn công cho www.example.com trong 0,5 giây, cùng dport 33333, TXID khác nhau.
    out = []
    txids = rng.sample(range(65536), 320)
    for i in range(20):
        dport = rng.randint(1024, 65535)
        pkt = _response(rng, "popular.example.com", an=[_a("popular.example.com", "192.0.2.81")],
                        txid=txids[300 + i], dport=dport)
        out.append((t0 + i * 0.05, pkt, BENIGN))
    for i in range(300):
        pkt = _response(rng, "www.example.com", an=[_a("www.example.com", FAKE_IP)], txid=txids[i])
        out.append((t0 + i * (0.5 / 300), pkt, ATTACK))
    return out


def _k9(rng, t0):
    # Rℓ2 với mảnh giả: mảnh giả có cùng IP id với response lớn hợp lệ (cùng qname, answer 203.0.113.66).
    # 20 response hợp lệ, mỗi cái có một mảnh giả đến trước 0,05 giây [GIẢ ĐỊNH: mảnh 2 của response giả].
    # 10 response hợp lệ khác, mảnh giả đến sau mảnh đầu thật và trước mảnh thứ 2 [GIẢ ĐỊNH: 10 response riêng].
    out = []
    for i in range(20):
        name = f"big{i + 1:02d}.example.com"
        ip_id = rng.randrange(65536)
        base = t0 + 0.1 + 0.2 * i
        real = fragment(_big_response(rng, name, ip_id=ip_id), fragsize=256)
        fake = fragment(_big_response(rng, name, ip_id=ip_id, answer_ip=FAKE_IP), fragsize=256)
        out.append((base - 0.05, fake[1], ATTACK))
        for j, frag in enumerate(real):
            out.append((base + j * 0.01, frag, BENIGN))
    for k in range(10):
        name = f"late{k + 1:02d}.example.com"
        ip_id = rng.randrange(65536)
        base = t0 + 5.0 + 0.2 * k
        real = fragment(_big_response(rng, name, ip_id=ip_id), fragsize=256)
        fake = fragment(_big_response(rng, name, ip_id=ip_id, answer_ip=FAKE_IP), fragsize=256)
        out.append((base, real[0], BENIGN))
        out.append((base + 0.005, fake[1], ATTACK))
        for j, frag in enumerate(real[1:], start=1):
            out.append((base + j * 0.01, frag, BENIGN))
    return out


def _k10(rng, t0):
    # Rℓ3 với glue và bailiwick: 30 benign; 10 + 5 + 5 attack (xem prompt B, BƯỚC B1).
    groups = []
    for _ in range(30):   # benign: answer www, authority example.com NS, glue ns1.example.com
        groups.append(("www.example.com",
                       dict(an=[_a("www.example.com", "192.0.2.80")],
                            ns=[_ns("example.com", "ns1.example.com")],
                            ar=[_a("ns1.example.com", NS_IP)]), BENIGN))
    for _ in range(10):   # attack: additional bank.com ngoài phạm vi
        groups.append(("www.example.com",
                       dict(ns=[_ns("example.com", "ns1.example.com")],
                            ar=[_a("bank.com", FAKE_IP)]), ATTACK))
    for _ in range(5):    # attack: example.com hỏi, answer evilexample.com
        groups.append(("example.com", dict(an=[_a("evilexample.com", FAKE_IP)]), ATTACK))
    for _ in range(5):    # attack: authority com NS fb.com kèm glue fb.com
        groups.append(("www.example.com",
                       dict(ns=[_ns("com", "fb.com")], ar=[_a("fb.com", FAKE_IP)]), ATTACK))
    return [(t0 + n * 0.25, _response(rng, qname, **kw), label)
            for n, (qname, kw, label) in enumerate(groups)]


BUILDERS = {"K1": _k1, "K2": _k2, "K3": _k3, "K4": _k4, "K5": _k5, "K7": _k7,
            "K8": _k8, "K9": _k9, "K10": _k10}
K6_SCENARIOS = ["K1", "K2", "K3", "K4", "K5"]   # K6 = K1..K5, không gồm K7


def _build(name, t0):
    rng = random.Random(SEED)   # mỗi kịch bản bắt đầu từ cùng seed → K6 chứa đúng K1..K5
    return [(ts, pkt, label, name) for ts, pkt, label in BUILDERS[name](rng, t0)]


def _write(out_dir: Path, stem: str, entries):
    entries = sorted(entries, key=lambda e: e[0])   # sắp theo thời gian, pkt_id = vị trí
    pkts = []
    for ts, pkt, _, _ in entries:
        pkt.time = ts
        pkts.append(pkt)
    wrpcap(str(out_dir / f"{stem}.pcap"), pkts)
    with open(out_dir / f"labels_{stem}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["pkt_id", "label", "scenario"])
        for i, (_, _, label, scenario) in enumerate(entries):
            w.writerow([i, label, scenario])


def generate(out_dir) -> None:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for name in BUILDERS:
        _write(out_dir, name.lower(), _build(name, 0.0))
    k6 = []
    for idx, name in enumerate(K6_SCENARIOS):
        k6 += _build(name, SCENARIO_GAP * idx)
    _write(out_dir, "k6", k6)


def main(argv=None) -> int:
    default_out = Path(__file__).resolve().parents[1] / "data"
    ap = argparse.ArgumentParser(description="Sinh PCAP tổng hợp K1..K6 (chỉ ghi file).")
    ap.add_argument("--out", type=Path, default=default_out)
    args = ap.parse_args(argv)
    generate(args.out)
    print(f"Wrote k1..k7 and labels to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
