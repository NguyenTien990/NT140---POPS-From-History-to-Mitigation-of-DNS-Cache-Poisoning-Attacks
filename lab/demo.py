"""Demo cảnh 1–4: truy vấn DNS thường đi qua POPS (R1, R2, R3).

Mỗi cảnh in các response trước và sau POPS, số truy vấn UDP/TCP tới authoritative và ĐẠT/LỖI.
Có cảnh lỗi thì thoát mã 1.
"""
import sys
import time

from labutil import AUTH, ask, big_txt, flush, fmt_pkt, mark, since, wait_quiet


def run(name, qtype, times=1):
    """Xóa cache, hỏi `times` lần, trả về câu trả lời của client và những gì log ghi được."""
    flush()
    wait_quiet()
    m = mark()
    replies = []
    for i in range(times):
        replies.append(ask(name, qtype))
    time.sleep(1)
    seen = since(m)
    # response của tên này, cộng các mảnh sau (mảnh sau không có qname)
    resp = [r for r in seen["pops"] if r.get("qname") in (name, None)]
    return replies, resp, seen


def decision(r):
    text = r["action"] + "".join(" " + rule for rule in r["matched"])
    if "R1" in r["matched"]:
        text += f" (đếm {r['r1']['count']} > 5)"
    if "R3" in r["matched"]:
        text += f" ({r['r3'].split()[1]} ngoài bailiwick)"
    return text


def print_table(resp):
    print(f"    {'nguồn':<6} {'trước POPS':<18} {'sau POPS':<18} quyết định")
    for r in resp:
        src = "auth" if r["in"]["src"] == AUTH else "child"
        print(f"    {src:<6} {fmt_pkt(r['in']):<18} {fmt_pkt(r.get('out')):<18} {decision(r)}")


def count_queries(seen, server, name):
    udp, tcp = 0, 0
    for q in seen[server]:
        if q["name"] == name:
            if q["tcp"]:
                tcp += 1
            else:
                udp += 1
    return udp, tcp


def actions(resp):
    return [(r["action"], r["matched"]) for r in resp]


def result(checks):
    failed = [name for name, ok in checks.items() if not ok]
    if failed:
        print("    LỖI: " + "; ".join(failed))
    else:
        print("    ĐẠT")
    return not failed


def scene1():
    print("\n[1] www.lab.test A")
    replies, resp, seen = run("www.lab.test", "A")
    print_table(resp)
    udp, tcp = count_queries(seen, "auth", "www.lab.test")
    print(f"    truy vấn: auth {udp} UDP + {tcp} TCP")
    return result({
        "POPS cho qua": actions(resp) == [("FORWARD", [])],
        "1 UDP, 0 TCP": (udp, tcp) == (1, 0),
        "client nhận đúng": replies == [(0, ["203.0.113.10"])],
    })


def scene2():
    print("\n[2] big.lab.test TXT")
    replies, resp, seen = run("big.lab.test", "TXT")
    print_table(resp)
    udp, tcp = count_queries(seen, "auth", "big.lab.test")
    print(f"    truy vấn: auth {udp} UDP + {tcp} TCP")
    resolver_got = [p for p in seen["resolver_in"] if p["proto"] == "UDP"]
    return result({
        "R2 cắt mảnh đầu, hủy mảnh sau": actions(resp) == [("TRUNCATE", ["R2"]), ("DROP", ["R2"])],
        "hai mảnh cùng IPID": len(resp) == 2 and resp[0]["in"]["ipid"] == resp[1]["in"]["ipid"],
        "resolver chỉ nhận 1 gói TC=1": len(resolver_got) == 1 and resolver_got[0].get("tc") == 1,
        "1 UDP, 1 TCP": (udp, tcp) == (1, 1),
        "client nhận đúng": replies == [(0, [big_txt()])],
    })


def scene3():
    print("\n[3] r1.lab.test A x6")
    replies, resp, seen = run("r1.lab.test", "A", times=6)
    print_table(resp)
    udp, tcp = count_queries(seen, "auth", "r1.lab.test")
    print(f"    truy vấn: auth {udp} UDP + {tcp} TCP")
    return result({
        "R1 đếm 1..6": [r["r1"]["count"] for r in resp] == [1, 2, 3, 4, 5, 6],
        "chỉ lần 6 bị R1 cắt": actions(resp) == [("FORWARD", [])] * 5 + [("TRUNCATE", ["R1"])],
        "6 UDP, 1 TCP": (udp, tcp) == (6, 1),
        "client nhận đúng cả 6": replies == [(0, ["203.0.113.20"])] * 6,
    })


def scene4():
    print("\n[4] www.child.lab.test A")
    replies, resp, seen = run("www.child.lab.test", "A")
    print_table(resp)
    udp, tcp = count_queries(seen, "auth", "www.child.lab.test")
    child_udp, child_tcp = count_queries(seen, "child", "www.child.lab.test")
    print(f"    truy vấn: auth {udp} UDP + {tcp} TCP, child {child_udp} UDP + {child_tcp} TCP")
    return result({
        "R3 cắt referral, cho qua câu trả lời của child": actions(resp) == [("TRUNCATE", ["R3"]), ("FORWARD", [])],
        "hỏi lại auth qua TCP rồi hỏi child": (udp, tcp) == (1, 1) and child_udp >= 1,
        "client nhận đúng": replies == [(0, ["203.0.113.30"])],
    })


def main():
    # Kiểm POPS đang chạy đủ ba luật trước khi demo
    m = mark()
    flush()
    ask("www.lab.test")
    time.sleep(1)
    log = since(m)["pops"]
    if not log or log[-1]["mode"] != "pops" or sorted(log[-1]["rules"]) != ["R1", "R2", "R3"]:
        print("LỖI: POPS không chạy đủ R1, R2, R3 (xem docker compose -f lab/compose.yml logs pops)")
        return 1
    print("POPS: R1, R2, R3")

    passed = 0
    for scene in [scene1, scene2, scene3, scene4]:
        if scene():
            passed += 1
    print(f"\nKết quả: {passed}/4 cảnh đạt")
    return 0 if passed == 4 else 1


if __name__ == "__main__":
    sys.exit(main())
