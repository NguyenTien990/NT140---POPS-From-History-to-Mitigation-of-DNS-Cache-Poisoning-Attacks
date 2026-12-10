"""Sinh PCAP tổng hợp K1–K5 và nhãn; chỉ ghi file, không gửi gói nào."""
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


def _a(name, ip):
    return DNSRR(rrname=name, type="A", rdata=ip, ttl=300)


def _ns(name, target):
    return DNSRR(rrname=name, type="NS", rdata=target, ttl=300)


def _response(rng, qname, an=(), ns=(), ar=(), txid=None, ip_id=None, dport=DPORT):
    """Response chuẩn từ NS_IP tới RESOLVER_IP."""
    if txid is None:
        txid = rng.randrange(65536)
    if ip_id is None:
        ip_id = rng.randrange(65536)
    return (IP(src=NS_IP, dst=RESOLVER_IP, id=ip_id) /
            UDP(sport=53, dport=dport) /
            DNS(id=txid, qr=1, aa=1, qd=[DNSQR(qname=qname, qtype="A")],
                an=list(an), ns=list(ns), ar=list(ar)))


def _big_response(rng, name, ip_id=None, answer_ip=None):
    """Response 20 bản ghi A, đủ để cắt thành nhiều mảnh; answer_ip dùng cho mảnh giả."""
    if answer_ip is None:
        an = [_a(name, f"192.0.2.{100 + i}") for i in range(20)]
    else:
        an = [_a(name, answer_ip) for _ in range(20)]
    return _response(rng, name, an=an, ip_id=ip_id)


def _k1(rng, t0):
    """R1: 300 response giả cho www.example.com trong 0,5 giây, xen 50 benign."""
    out = []
    txids = rng.sample(range(65536), 300)
    for i in range(300):
        pkt = _response(rng, "www.example.com", an=[_a("www.example.com", FAKE_IP)], txid=txids[i])
        out.append((t0 + i * (0.5 / 300), pkt, ATTACK))
    for m in range(50):
        name = f"other{m + 1:02d}.example.com"
        out.append((t0 + (m + 0.5) * (0.5 / 50), _response(rng, name, an=[_a(name, "192.0.2.80")]), BENIGN))
    return out


def _k2(rng, t0):
    """R1 chặn nhầm: 20 response hợp lệ cho popular.example.com trong 1 giây, xen 30 benign."""
    out = []
    for i in range(20):
        pkt = _response(rng, "popular.example.com", an=[_a("popular.example.com", "192.0.2.81")])
        out.append((t0 + i * 0.05, pkt, BENIGN))
    for m in range(30):
        name = f"other{m + 1:02d}.example.com"
        out.append((t0 + (m + 0.5) * 0.03, _response(rng, name, an=[_a(name, "192.0.2.80")]), BENIGN))
    return out


def _k3(rng, t0):
    """R2: response không phân mảnh, response lớn đủ mảnh, và mảnh sau đứng một mình."""
    out = []
    for i in range(20):
        name = f"nofrag{i + 1:02d}.example.com"
        out.append((t0 + i * 0.05, _response(rng, name, an=[_a(name, "192.0.2.82")]), BENIGN))
    for i in range(20):
        frags = fragment(_big_response(rng, f"big{i + 1:02d}.example.com"), fragsize=256)
        for j, frag in enumerate(frags):
            out.append((t0 + 1.0 + i * 0.1 + j * 0.01, frag, BENIGN))
    for i in range(20):
        frags = fragment(_big_response(rng, f"spoof{i + 1:02d}.example.com"), fragsize=256)
        out.append((t0 + 3.0 + i * 0.05, frags[1], ATTACK))
    return out


def _k4(rng, t0):
    """R2: mảnh giả cùng IP id với response lớn hợp lệ, đến trước hoặc chen giữa."""
    out = []
    for i in range(20):
        name = f"big{i + 1:02d}.example.com"
        ip_id = rng.randrange(65536)
        base = t0 + 0.1 + 0.2 * i
        real = fragment(_big_response(rng, name, ip_id=ip_id), fragsize=256)
        fake = fragment(_big_response(rng, name, ip_id=ip_id, answer_ip=FAKE_IP), fragsize=256)
        out.append((base - 0.05, fake[1], ATTACK))  # [GIẢ ĐỊNH] mảnh 2 của response giả
        for j, frag in enumerate(real):
            out.append((base + j * 0.01, frag, BENIGN))
    for k in range(10):
        name = f"late{k + 1:02d}.example.com"
        ip_id = rng.randrange(65536)
        base = t0 + 5.0 + 0.2 * k
        real = fragment(_big_response(rng, name, ip_id=ip_id), fragsize=256)
        fake = fragment(_big_response(rng, name, ip_id=ip_id, answer_ip=FAKE_IP), fragsize=256)
        out.append((base, real[0], BENIGN))
        out.append((base + 0.005, fake[1], ATTACK))  # [GIẢ ĐỊNH] 10 response riêng
        for j, frag in enumerate(real[1:], start=1):
            out.append((base + j * 0.01, frag, BENIGN))
    return out


def _k5(rng, t0):
    """R3: glue, answer/authority hợp lệ, bank.com và evilexample.com ngoài phạm vi."""
    groups = []
    for _ in range(30):
        groups.append(("www.example.com",
                       dict(an=[_a("www.example.com", "192.0.2.80")],
                            ns=[_ns("example.com", "ns1.example.com")]), BENIGN))
    for _ in range(10):
        groups.append(("example.net", dict(ar=[_a("bank.com", FAKE_IP)]), ATTACK))
    for _ in range(10):
        groups.append(("www.example.com", dict(ar=[_a("ns1.example.com", NS_IP)]), BENIGN))
    for _ in range(5):
        groups.append(("example.com", dict(an=[_a("evilexample.com", FAKE_IP)]), ATTACK))
    return [(t0 + n * 0.25, _response(rng, qname, **kw), label)
            for n, (qname, kw, label) in enumerate(groups)]


BUILDERS = {"K1": _k1, "K2": _k2, "K3": _k3, "K4": _k4, "K5": _k5}


def _write(out_dir: Path, name: str, entries):
    entries = sorted(entries, key=lambda e: e[0])
    pkts = []
    for ts, pkt, _ in entries:
        pkt.time = ts
        pkts.append(pkt)
    stem = name.lower()
    wrpcap(str(out_dir / f"{stem}.pcap"), pkts)
    with open(out_dir / f"labels_{stem}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["pkt_id", "label", "scenario"])
        for i, (_, _, label) in enumerate(entries):
            w.writerow([i, label, name])


def generate(out_dir) -> None:
    """Ghi K1–K5 vào out_dir. Mỗi kịch bản dùng bộ sinh số ngẫu nhiên riêng với cùng seed."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, build in BUILDERS.items():
        _write(out_dir, name, build(random.Random(SEED), 0.0))


def main(argv=None) -> int:
    default_out = Path(__file__).resolve().parents[1] / "data"
    ap = argparse.ArgumentParser(description="Sinh PCAP tổng hợp và nhãn.")
    ap.add_argument("--out", type=Path, default=default_out)
    args = ap.parse_args(argv)
    generate(args.out)
    print(f"Wrote k1..k5 and labels to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
