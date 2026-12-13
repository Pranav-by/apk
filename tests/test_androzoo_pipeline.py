"""Unit tests for the AndroZoo malicious APK collection pipeline."""

from __future__ import annotations

from src.dataset_expansion.androzoo_client import (
    AndroZooCandidate,
    filter_androzoo_row,
    interleave_by_year,
    tiered_min_vt,
)
from src.dataset_expansion.config import redact_secret


def test_tiered_min_vt() -> None:
    assert tiered_min_vt("2021") == 10
    assert tiered_min_vt("2022") == 10
    assert tiered_min_vt("2023") == 10
    assert tiered_min_vt("2024") == 5
    assert tiered_min_vt("2025") == 5
    assert tiered_min_vt("2026") == 5


def test_filter_androzoo_row() -> None:
    max_sz = 500 * 1024 * 1024
    sha_ok = "a" * 64
    row_2022_ok = [sha_ok, "", "", "2022-05-01 00:00:00", "102400", "com.bad.app", "1", "12", "2022-05-02", "500", "play.google.com"]
    c = filter_androzoo_row(row_2022_ok, max_sz)
    assert c is not None
    assert c.sha256 == sha_ok
    assert c.vt_detection == 12

    # 2022 with vt=7 fails tiered >=10
    row_2022_low = [sha_ok, "", "", "2022-05-01 00:00:00", "102400", "com.bad.app", "1", "7", "2022-05-02", "500", "play.google.com"]
    assert filter_androzoo_row(row_2022_low, max_sz) is None

    # 2025 with vt=6 passes tiered >=5
    row_2025_ok = [sha_ok, "", "", "2025-03-10 00:00:00", "204800", "com.new.bad", "2", "6", "2025-03-11", "500", "anzhi"]
    assert filter_androzoo_row(row_2025_ok, max_sz) is not None

    # Pre-2021 excluded
    row_2020 = [sha_ok, "", "", "2020-05-01 00:00:00", "102400", "com.old.app", "1", "30", "2020-05-02", "500", "play.google.com"]
    assert filter_androzoo_row(row_2020, max_sz) is None

    # Oversized excluded
    row_big = [sha_ok, "", "", "2025-03-10 00:00:00", str(max_sz + 1), "com.big", "1", "20", "2025-03-11", "500", "play.google.com"]
    assert filter_androzoo_row(row_big, max_sz) is None


def test_interleave_by_year() -> None:
    c21 = AndroZooCandidate("1" * 64, "2021-01-01", 10, "a", "1", 15, "", "")
    c22 = AndroZooCandidate("2" * 64, "2022-01-01", 10, "b", "1", 15, "", "")
    c25 = AndroZooCandidate("3" * 64, "2025-01-01", 10, "c", "1", 6, "", "")
    c25b = AndroZooCandidate("4" * 64, "2025-02-01", 10, "d", "1", 7, "", "")
    out = interleave_by_year({"2021": [c21], "2022": [c22], "2025": [c25, c25b]})
    assert [x.sha256[0] for x in out] == ["1", "2", "3", "4"]


def test_redact_androzoo_key() -> None:
    assert redact_secret("url?apikey=MYSECRET&sha256=abc", "MYSECRET") == "url?apikey=[REDACTED]&sha256=abc"

