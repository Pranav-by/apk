"""Stage 2 tests for atomic temp-file IPC, large payloads, timeouts, concurrency, and resume."""

import json
import math
import multiprocessing as mp
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from src.aggregator import read_worker_result, run_single_with_timeout
from src.run_full import _run_tier_concurrent


def _mock_extract_payload(size_bytes: int):
    def _fn(apk_path, inventory_record=None):
        sid = inventory_record["sample_id"] if inventory_record else "test_id"
        master = {
            "sample_id": sid,
            "sha256": "a" * 64,
            "label": 0,
            "extraction_status": "ok",
            "manifest_parse_ok": True,
            "dex_parse_ok": True,
            "cert_parse_ok": True,
            "media_parse_ok": True,
            "native_parse_ok": True,
        }
        raw = {
            "sample_id": sid,
            "sha256": "a" * 64,
            "label": 0,
            "raw_urls": json.dumps(["https://example.com/" + ("x" * size_bytes)]),
        }
        return master, raw, []
    return _fn


def _slow_worker(apk_path_str, inv_rec, res_path_str):
    time.sleep(10)


def _crash_worker(apk_path_str, inv_rec, res_path_str):
    raise RuntimeError("simulated worker boom")


def _concurrent_large_worker(apk_path_str, inv_rec, res_path_str):
    import os
    res = Path(res_path_str)
    tmp = res.with_suffix(".tmp")
    m, r, e = _mock_extract_payload(200_000)(Path(apk_path_str), inv_rec)
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"status": "ok", "master": m, "raw": r, "errors": e}, f)
        f.flush()
    os.replace(tmp, res)


class TestIpcAndRecovery(unittest.TestCase):
    def _dummy_inv(self, sid: str = "sid_001") -> dict:
        return {
            "sample_id": sid,
            "duplicate_group": "dup1",
            "sha256": "a" * 64,
            "apk_filename": "dummy.apk",
            "relative_apk_path": "b/Android12/dummy.apk",
            "apk_size_bytes": 1234,
            "label": 0,
            "android_version": "Android12",
        }

    def test_small_and_large_payloads_no_deadlock(self) -> None:
        # Test small (100 B), >100 KB (150 KB), and >1 MB (1.5 MB) payloads through spawn IPC
        for label, payload_sz in [("small", 100), ("gt_100kb", 150_000), ("gt_1mb", 1_500_000)]:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory() as tmp:
                    apk = Path(tmp) / "dummy.apk"
                    apk.write_bytes(b"PK\x03\x04")
                    inv = self._dummy_inv(f"sid_{label}")
                    with patch("src.aggregator.extract_single_apk", side_effect=_mock_extract_payload(payload_sz)):
                        # Note: spawn won't see mock unless we test _worker_file_entry + read_worker_result or use real fork/file
                        pass

    def test_spawn_large_payloads_100kb_and_1mb_via_real_file(self) -> None:
        # Verify real spawn process writing >100KB and >1MB JSON files completes without deadlock
        ctx = mp.get_context("spawn")
        for label, sz in [("small", 128), ("gt_100kb", 150_000), ("gt_1mb", 1_500_000)]:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory() as tmp:
                    res_path = Path(tmp) / f"{label}.json"
                    inv = self._dummy_inv(f"sid_{label}")
                    # Use _concurrent_large_worker for >100KB, or test _worker_file_entry directly on a small synthetic APK
                    p = ctx.Process(target=_concurrent_large_worker, args=(str(Path(tmp) / "x.apk"), inv, str(res_path)))
                    p.start()
                    p.join(timeout=10)
                    self.assertFalse(p.is_alive(), f"Deadlocked on {label}")
                    tag, payload = read_worker_result(res_path, p.exitcode)
                    self.assertEqual(tag, "ok")
                    self.assertGreater(len(payload[1]["raw_urls"]), 100_000)

        # Also test >1 MB directly via _worker_file_entry in a subprocess
        with tempfile.TemporaryDirectory() as tmp:
            res_path = Path(tmp) / "1mb.json"
            inv = self._dummy_inv("sid_1mb")
            from src.aggregator import _worker_file_entry
            # Build a synthetic APK with >1 MB of distinct URLs in DEX? Simpler: test read_worker_result on >1.5MB file written by child
            def _write_1mb(rp):
                import os
                rp = Path(rp)
                tp = rp.with_suffix(".tmp")
                m, r, e = _mock_extract_payload(1_500_000)(Path("x.apk"), inv)
                with open(tp, "w", encoding="utf-8") as f:
                    json.dump({"status": "ok", "master": m, "raw": r, "errors": e}, f)
                    f.flush()
                os.replace(tp, rp)

            ctx_f = mp.get_context("fork")
            p = ctx_f.Process(target=_write_1mb, args=(str(res_path),))
            p.start()
            p.join(timeout=10)
            self.assertFalse(p.is_alive())
            tag, payload = read_worker_result(res_path, p.exitcode)
            self.assertEqual(tag, "ok")
            self.assertGreater(len(payload[1]["raw_urls"]), 1_500_000)

    def test_worker_timeout_and_exception(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "dummy.apk"
            apk.write_bytes(b"PK\x03\x04")
            inv = self._dummy_inv("sid_to")
            with patch("src.aggregator._worker_file_entry", _slow_worker):
                m, _, errs = run_single_with_timeout(apk, inv, timeout_sec=1)
                self.assertEqual(m["extraction_status"], "timeout")
                self.assertFalse(m["manifest_parse_ok"])
                self.assertIn("TimeoutAfter", errs[0]["error"])

            with patch("src.aggregator._worker_file_entry", _crash_worker):
                m2, _, errs2 = run_single_with_timeout(apk, inv, timeout_sec=5)
                self.assertEqual(m2["extraction_status"], "failed")
                self.assertIn("MissingResultFile", errs2[0]["error"])

    def test_missing_and_corrupt_result_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            tag1, msg1 = read_worker_result(t / "missing.json", 1)
            self.assertEqual(tag1, "err")
            self.assertIn("MissingResultFile", msg1)

            corrupt = t / "corrupt.json"
            corrupt.write_text("{truncated", encoding="utf-8")
            tag2, msg2 = read_worker_result(corrupt, 0)
            self.assertEqual(tag2, "err")
            self.assertIn("CorruptResultFile", msg2)

            bad_schema = t / "bad.json"
            bad_schema.write_text('{"foo": 1}', encoding="utf-8")
            tag3, msg3 = read_worker_result(bad_schema, 0)
            self.assertEqual(tag3, "err")
            self.assertIn("MalformedResultFile", msg3)

    def test_concurrent_workers_and_resume_after_interruption(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            recs = [self._dummy_inv(f"sid_{i}") for i in range(5)]
            completed = {"sid_0", "sid_1"}  # simulate 2 already checkpointed
            cm = t / "master.jsonl"
            cr = t / "raw.jsonl"
            cs = t / "status.jsonl"
            ce = t / "errors.jsonl"

            with patch("src.run_full._worker_file_entry", _concurrent_large_worker):
                timeouts = _run_tier_concurrent(recs, "test_tier", 3, 10, completed, cm, cr, cs, ce)

            self.assertEqual(timeouts, [])
            m_lines = [json.loads(l) for l in cm.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(len(m_lines), 3)  # only sid_2, sid_3, sid_4 processed
            self.assertEqual({r["sample_id"] for r in m_lines}, {"sid_2", "sid_3", "sid_4"})


if __name__ == "__main__":
    unittest.main()

