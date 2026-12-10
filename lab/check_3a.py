"""Thí nghiệm 3A: hỏi một lần rồi xem gói ở ba chỗ: auth gửi đi, POPS nhận, resolver nhận.

Dùng: python lab/check_3a.py pass|pops|drop|stopped   (khớp với POPS_MODE đang chạy)
"""
import json
import sys
import time

from labutil import AUTH, LAB, ask, big_txt, flush, fmt_pkt, mark, since, wait_quiet


def udp_from_auth(packets):
    return [p for p in packets if p["proto"] == "UDP" and p["src"] == AUTH]


def show(packets):
    if len(packets) > 3:
        return f"{len(packets)} gói"
    return " | ".join(fmt_pkt(p) for p in packets) or "-"


def main(mode):
    if mode == "stopped":
        name, qtype, expected = "www.lab.test", "A", "203.0.113.10"
    else:
        name, qtype, expected = "big.lab.test", "TXT", big_txt()

    flush()
    wait_quiet()
    m = mark()
    start = time.time()
    rcode, answers = ask(name, qtype)
    elapsed = time.time() - start
    time.sleep(1.5)
    seen = since(m)

    sent = udp_from_auth(seen["auth_out"])
    arrived = udp_from_auth(seen["pops_in"])
    received = udp_from_auth(seen["resolver_in"])
    queries = [q for q in seen["auth"] if q["name"] == name]
    tcp = sum(q["tcp"] for q in queries)
    timeline = ", ".join(f"{'TCP' if q['tcp'] else 'UDP'}@{(q['time'] - queries[0]['time']) * 1000:.0f}ms"
                         for q in queries)
    correct = rcode == 0 and answers == [expected]

    print(f"\n[{mode}] {name} {qtype}")
    print(f"    auth gửi : {show(sent)}")
    print(f"    POPS nhận: {show(arrived)}")
    print(f"    resolver : {show(received)}")
    print(f"    truy vấn : {timeline or '-'} | client: {'đúng' if correct else 'lỗi'} sau {elapsed:.2f}s")

    fragmented = any(p["offset"] > 0 for p in sent)
    pops_saw_fragments = any(r["in"]["offset"] > 0 for r in seen["pops"])
    if mode == "pops":
        checks = {
            "auth gửi response phân mảnh, TC=0": fragmented and sent[0].get("tc") == 0,
            "POPS thấy từng mảnh": pops_saw_fragments,
            "resolver chỉ nhận 1 gói TC=1": len(received) == 1 and received[0].get("tc") == 1,
            "resolver hỏi lại qua TCP": tcp >= 1,
            "client nhận đúng": correct,
        }
    elif mode == "pass":
        checks = {
            "auth gửi response phân mảnh": fragmented,
            "POPS thấy từng mảnh": pops_saw_fragments,
            "resolver nhận đủ các mảnh": len(received) >= 2,
            "không có truy vấn TCP": tcp == 0,
            "client nhận đúng": correct,
        }
    elif mode == "drop":
        checks = {
            "auth gửi response phân mảnh": fragmented,
            "POPS thấy từng mảnh": pops_saw_fragments,
            "resolver không nhận gói UDP nào": not received,
        }
    else:   # stopped: tiến trình POPS đã dừng nhưng luật nft vẫn còn
        checks = {
            "response đi vào POPS": len(arrived) > 0,
            "không tới được resolver": not received,
            "POPS không ghi log mới": not seen["pops"],
        }

    failed = [label for label, ok in checks.items() if not ok]
    print("    ĐẠT" if not failed else "    LỖI: " + "; ".join(failed))

    # Lưu bằng chứng (vì pcap bị ghi đè mỗi lần tạo lại container)
    evidence = {"checks": checks, "client": [rcode, round(elapsed, 3), correct], "queries": timeline,
                "sent": sent, "arrived": arrived, "received": received, "pops": seen["pops"]}
    with open(f"{LAB}3a-{mode}.json", "w", encoding="utf-8") as f:
        json.dump(evidence, f, ensure_ascii=False, indent=1)
    return not failed


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("pass", "pops", "drop", "stopped"):
        sys.exit(__doc__)
    sys.exit(0 if main(sys.argv[1]) else 1)
