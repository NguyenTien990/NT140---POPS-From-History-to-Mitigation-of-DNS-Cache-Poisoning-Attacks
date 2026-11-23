import random
from collections import Counter

import pytest

from pops.cms import CountMinSketch


def test_01_d_or_w_zero_raises():
    with pytest.raises(ValueError):
        CountMinSketch(0, 200)
    with pytest.raises(ValueError):
        CountMinSketch(5, 0)


def test_02_fresh_sketch_estimates_zero():
    cms = CountMinSketch(5, 200)
    assert cms.estimate("www.example.com") == 0


def test_03_single_key_added_seven_times():
    cms = CountMinSketch(5, 200)
    for _ in range(7):
        cms.add("www.example.com")
    assert cms.estimate("www.example.com") == 7


def test_04_no_undercount_for_1000_random_keys():
    rng = random.Random(1)
    keys = [f"k{rng.randrange(10**9)}.example.com" for _ in range(1000)]
    truth = Counter(keys)
    cms = CountMinSketch(5, 200)
    for k in keys:
        cms.add(k)
    for k, f in truth.items():
        assert cms.estimate(k) >= f


def test_05_same_seed_gives_same_hash_indices():
    a = CountMinSketch(5, 200, seed=42)
    b = CountMinSketch(5, 200, seed=42)
    x = CountMinSketch._to_int("www.example.com")
    assert a.ab == b.ab
    assert [a._idx(i, x) for i in range(5)] == [b._idx(i, x) for i in range(5)]


def test_06_negative_delta_raises():
    cms = CountMinSketch(5, 200)
    with pytest.raises(ValueError):
        cms.add("www.example.com", delta=-1)


def test_07_reset_clears_all_counters():
    cms = CountMinSketch(5, 200)
    for k in ["a.example.com", "b.example.com", "c.example.com"]:
        for _ in range(3):
            cms.add(k)
    cms.reset()
    assert cms.estimate("a.example.com") == 0
    assert cms.estimate("b.example.com") == 0
    assert cms.estimate("c.example.com") == 0


def test_08_counter_saturates_at_max_count():
    cms = CountMinSketch(5, 200, max_count=15)
    for _ in range(20):
        cms.add("www.example.com")
    assert cms.estimate("www.example.com") == 15


# Test 11: ép bảng băm theo mục 5 của 02-dac-ta-CountMinSketch.md (d=3, w=4).
# Key được ánh xạ thành ký tự đơn để bảng băm tra cứu trực tiếp.
HAND_TABLE = {"a": (1, 2, 0), "b": (1, 3, 3), "c": (2, 2, 1)}


def test_11_hand_computed_example(monkeypatch):
    monkeypatch.setattr(CountMinSketch, "_to_int", staticmethod(lambda key: ord(key)))
    monkeypatch.setattr(
        CountMinSketch, "_idx", lambda self, i, x: HAND_TABLE[chr(x)][i]
    )
    cms = CountMinSketch(3, 4)
    for k in "aabca":  # chuỗi Add: a, a, b, c, a
        cms.add(k)
    assert [cms.estimate(k) for k in "abc"] == [3, 1, 1]
