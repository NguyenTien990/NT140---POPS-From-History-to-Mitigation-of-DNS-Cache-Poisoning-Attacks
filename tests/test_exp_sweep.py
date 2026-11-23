import csv
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import exp_sweep  # noqa: E402

SMALL = {"d": [5], "w": [200], "tau": [5], "W": [1.0]}


@pytest.fixture(scope="module")
def rows():
    return exp_sweep.sweep(ROOT / "data", grid=SMALL)


def test_small_grid_matches_baseline_numbers(rows):
    assert len(rows) == 1
    r = rows[0]
    assert r["leaked_k2"] == 5
    assert r["fp_k3"] == pytest.approx(0.3)


def test_row_has_all_columns(rows):
    r = rows[0]
    for col in exp_sweep.COLUMNS:
        assert col in r
    assert r["counter_bits"] == 5 * 200 * 32
    assert r["bound_eps_n"] == pytest.approx((exp_sweep.math.e / 200) * r["N_k7"])


def test_csv_written_with_header(tmp_path, rows):
    out = tmp_path / "sweep.csv"
    exp_sweep.write_csv(out, rows)
    with open(out, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == exp_sweep.COLUMNS
        assert len(list(reader)) == 1
