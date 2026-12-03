"""In nội dung gói trước và sau POPS: python tools/show_pkt.py k2 5 6 [--variant improved]"""
import argparse
import csv
import socket
import struct

TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 16: "TXT", 28: "AAAA"}


def read_pcap(path):
    d = open(path, "rb").read()
    off, pkts = 24, []
    while off < len(d):
        n = struct.unpack("<I", d[off + 8:off + 12])[0]
        pkts.append(d[off + 16:off + 16 + n])
        off += 16 + n
    return pkts


def name(buf, off):
    labels, end = [], None
    while True:
        ln = buf[off]
        if ln & 0xC0:
            end = end or off + 2
            off = ((ln & 0x3F) << 8) | buf[off + 1]
            continue
        off += 1
        if ln == 0:
            return ".".join(labels) or ".", end or off
        labels.append(buf[off:off + ln].decode("ascii", "ignore"))
        off += ln


def show(raw):
    ihl = (raw[0] & 15) * 4
    src, dst = socket.inet_ntoa(raw[12:16]), socket.inet_ntoa(raw[16:20])
    fo = struct.unpack(">H", raw[6:8])[0]
    mf, frag = fo >> 13 & 1, (fo & 0x1FFF) * 8
    print(f"    IP  {src} -> {dst}  len={len(raw)}  MF={mf}  frag_offset={frag}")
    if frag:
        print("    (mảnh sau: không có UDP/DNS header, không có question)")
        return
    dns = raw[ihl + 8:]
    txid, fl, qd, an, ns, ar = struct.unpack(">HHHHHH", dns[:12])
    print(f"    DNS id=0x{txid:04x}  QR={fl >> 15}  TC={fl >> 9 & 1}  "
          f"QD={qd} AN={an} NS={ns} AR={ar}")
    off = 12
    for _ in range(qd):
        q, off = name(dns, off)
        off += 4
        print(f"    Question:   {q}")
    for sec, cnt in (("Answer", an), ("Authority", ns), ("Additional", ar)):
        for _ in range(cnt):
            try:
                rr, off = name(dns, off)
                t, _, _, rdlen = struct.unpack(">HHIH", dns[off:off + 10])
                rd = dns[off + 10:off + 10 + rdlen]
                if len(rd) < rdlen:
                    raise IndexError
            except (IndexError, struct.error):
                print(f"    {sec + ':':<11} (bị cắt ở ranh giới mảnh)")
                return
            val = socket.inet_ntoa(rd) if t == 1 else name(dns, off + 10)[0] if t in (2, 5) else ""
            print(f"    {sec + ':':<11} {rr} {TYPES.get(t, t)} {val}")
            off += 10 + rdlen


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario")
    ap.add_argument("ids", nargs="+", type=int)
    ap.add_argument("--variant", default="baseline")
    a = ap.parse_args()
    tag = a.scenario + ("" if a.variant == "baseline" else "_" + a.variant)
    pin = read_pcap(f"data/{a.scenario}.pcap")
    pout = read_pcap(f"results/{tag}_out.pcap")
    rows = list(csv.DictReader(open(f"results/{tag}_verdicts.csv", encoding="utf-8")))
    out_idx = {}  # out.pcap chỉ chứa gói FORWARD/TRUNCATE, theo thứ tự vào
    for r in rows:
        if r["action"] != "DROP":
            out_idx[int(r["pkt_id"])] = len(out_idx)
    for i in a.ids:
        r = rows[i]
        why = f" ({r['rule']}: {r['reason']})" if r["rule"] else ""
        print(f"=== Gói {i}: {r['action']}{why}")
        print("  VÀO POPS:")
        show(pin[i])
        print("  RA KHỎI POPS:")
        if i in out_idx:
            show(pout[out_idx[i]])
        else:
            print("    (bị hủy, không chuyển tới resolver)")
        print()


if __name__ == "__main__":
    main()
