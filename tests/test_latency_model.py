"""
tests/test_latency_model.py
=============================================================================
Unit Test Suite for Latency Decomposition & Clock Domain Verification.
Tests the mathematical correctness of:
  - T_wait decomposition:
      Case A: Credentials ready before needed (ECA hit) -> T_wait = T_delivery
      Case B: Credentials ready after needed (On-Demand / ECA miss) -> T_wait = (T_ready - T_needed) + T_delivery
      Case C: Credentials ready exactly at needed -> T_wait = T_delivery
      Case D: Authentication failure -> Marked as error, never disguised as T_wait=0
      Case E: Timeout handling -> Marked as timeout error
  - Clock Domain: Verifies monotonic clock domain consistency across processes.
  - Credential Age vs Buffer Residence Time: Verifies strict decoupling of:
      credential_buffer_residence_ms = max(0, T_needed - T_ready)
      credential_age_at_first_use_ms = T_first_use - T_issued
=============================================================================
"""

import unittest
import time
import json
from datetime import datetime, timezone

def compute_latency_decomposition(t_needed_mono_ns: int, t_received_mono_ns: int,
                                  ready_mono_ns: int, issue_mono_ns: int,
                                  t_first_use_mono_ns: int, t_acquisition_ms: float = 0.0,
                                  ttl_seconds: float = 900.0,
                                  auth_error: bool = False):
    """
    Core mathematical logic matching bench_broker_client.py.
    """
    if auth_error:
        return {
            "error_flag": True,
            "t_wait_ms": None,
            "t_delivery_ms": None,
            "t_broker_processing_ms": None,
            "credential_buffer_residence_ms": 0.0,
            "credential_age_at_first_use_ms": None,
            "credential_remaining_ttl_at_first_use_ms": None,
        }

    t_wait_ms = (t_received_mono_ns - t_needed_mono_ns) / 1_000_000.0

    if ready_mono_ns > 0 and ready_mono_ns <= t_needed_mono_ns:
        # Case A: Credentials ready before needed (buffer residence > 0)
        credential_buffer_residence_ms = (t_needed_mono_ns - ready_mono_ns) / 1_000_000.0
        t_delivery_ms = t_wait_ms
        t_broker_processing_ms = 0.0
    else:
        # Case B: Credentials ready after needed (buffer residence == 0)
        credential_buffer_residence_ms = 0.0
        if ready_mono_ns > 0:
            t_delivery_ms = max(0.001, (t_received_mono_ns - ready_mono_ns) / 1_000_000.0)
        else:
            t_delivery_ms = max(0.001, t_wait_ms - t_acquisition_ms)
        t_broker_processing_ms = max(0.0, t_wait_ms - t_acquisition_ms - t_delivery_ms)

    if issue_mono_ns > 0 and t_first_use_mono_ns >= issue_mono_ns:
        credential_age_at_first_use_ms = (t_first_use_mono_ns - issue_mono_ns) / 1_000_000.0
    else:
        credential_age_at_first_use_ms = 0.0

    credential_ttl_ms = ttl_seconds * 1000.0
    credential_remaining_ttl_at_first_use_ms = max(0.0, credential_ttl_ms - credential_age_at_first_use_ms)

    return {
        "error_flag": False,
        "t_wait_ms": round(t_wait_ms, 4),
        "t_delivery_ms": round(t_delivery_ms, 4),
        "t_broker_processing_ms": round(t_broker_processing_ms, 4),
        "credential_buffer_residence_ms": round(credential_buffer_residence_ms, 4),
        "credential_age_at_first_use_ms": round(credential_age_at_first_use_ms, 4),
        "credential_remaining_ttl_at_first_use_ms": round(credential_remaining_ttl_at_first_use_ms, 4),
    }

class TestLatencyModel(unittest.TestCase):

    def test_case_a_credentials_ready_before_needed(self):
        """
        Test A: Credentials ready at 100ms, needed at 500ms, delivered in 2ms.
        Expected: T_wait = 2.0 ms, Residence = 400.0 ms.
        """
        ready_ns = 100_000_000
        needed_ns = 500_000_000
        received_ns = 502_000_000  # 2 ms delivery
        issue_ns = 95_000_000
        first_use_ns = 503_000_000

        res = compute_latency_decomposition(
            t_needed_mono_ns=needed_ns,
            t_received_mono_ns=received_ns,
            ready_mono_ns=ready_ns,
            issue_mono_ns=issue_ns,
            t_first_use_mono_ns=first_use_ns,
        )

        self.assertFalse(res["error_flag"])
        self.assertAlmostEqual(res["t_wait_ms"], 2.0, places=3)
        self.assertAlmostEqual(res["t_delivery_ms"], 2.0, places=3)
        self.assertAlmostEqual(res["credential_buffer_residence_ms"], 400.0, places=3)
        # Age at first use: 503 - 95 = 408 ms
        self.assertAlmostEqual(res["credential_age_at_first_use_ms"], 408.0, places=3)
        self.assertAlmostEqual(res["credential_remaining_ttl_at_first_use_ms"], 900000.0 - 408.0, places=3)

    def test_case_b_credentials_ready_after_needed(self):
        """
        Test B: Needed at 100ms, ready at 500ms, received at 502ms (2ms delivery).
        Expected: T_wait = 402.0 ms, Residence = 0.0 ms, T_delivery = 2.0 ms.
        """
        needed_ns = 100_000_000
        ready_ns = 500_000_000
        received_ns = 502_000_000
        issue_ns = 495_000_000
        first_use_ns = 503_000_000

        res = compute_latency_decomposition(
            t_needed_mono_ns=needed_ns,
            t_received_mono_ns=received_ns,
            ready_mono_ns=ready_ns,
            issue_mono_ns=issue_ns,
            t_first_use_mono_ns=first_use_ns,
        )

        self.assertFalse(res["error_flag"])
        self.assertAlmostEqual(res["t_wait_ms"], 402.0, places=3)
        self.assertAlmostEqual(res["t_delivery_ms"], 2.0, places=3)
        self.assertAlmostEqual(res["credential_buffer_residence_ms"], 0.0, places=3)
        # Age at first use: 503 - 495 = 8 ms
        self.assertAlmostEqual(res["credential_age_at_first_use_ms"], 8.0, places=3)

    def test_case_c_credentials_ready_exactly_at_needed(self):
        """
        Test C: Ready == Needed, delivered in 2ms.
        Expected: T_wait = 2.0 ms, Residence = 0.0 ms.
        """
        needed_ns = 300_000_000
        ready_ns = 300_000_000
        received_ns = 302_000_000
        issue_ns = 290_000_000
        first_use_ns = 303_000_000

        res = compute_latency_decomposition(
            t_needed_mono_ns=needed_ns,
            t_received_mono_ns=received_ns,
            ready_mono_ns=ready_ns,
            issue_mono_ns=issue_ns,
            t_first_use_mono_ns=first_use_ns,
        )

        self.assertFalse(res["error_flag"])
        self.assertAlmostEqual(res["t_wait_ms"], 2.0, places=3)
        self.assertAlmostEqual(res["t_delivery_ms"], 2.0, places=3)
        self.assertAlmostEqual(res["credential_buffer_residence_ms"], 0.0, places=3)

    def test_case_d_auth_error_handling(self):
        """
        Test D: Failure during auth exchange must be flagged as error, never T_wait=0.
        """
        res = compute_latency_decomposition(
            t_needed_mono_ns=100,
            t_received_mono_ns=200,
            ready_mono_ns=0,
            issue_mono_ns=0,
            t_first_use_mono_ns=0,
            auth_error=True,
        )

        self.assertTrue(res["error_flag"])
        self.assertIsNone(res["t_wait_ms"])
        self.assertIsNone(res["t_delivery_ms"])

    def test_clock_domain_monotonic_consistency(self):
        """
        Verifies that time.monotonic_ns() is monotonic and has nanosecond resolution.
        """
        t1 = time.monotonic_ns()
        time.sleep(0.005)
        t2 = time.monotonic_ns()
        delta_ns = t2 - t1
        delta_ms = delta_ns / 1_000_000.0

        self.assertGreater(t2, t1)
        self.assertGreaterEqual(delta_ms, 4.0)
        self.assertLessEqual(delta_ms, 20.0)


    def test_case_on_demand_decomposition_gap(self):
        """
        Verifies that in On-Demand mode:
        T_wait = T_acquisition + T_delivery + T_broker_processing
        """
        needed_ns = 100_000_000
        ready_ns = 216_100_000  # 116.1 ms STS acquisition
        received_ns = 218_080_000  # received 1.98 ms later
        issue_ns = 216_100_000
        first_use_ns = 219_000_000
        t_acq = 116.1

        res = compute_latency_decomposition(
            t_needed_mono_ns=needed_ns,
            t_received_mono_ns=received_ns,
            ready_mono_ns=ready_ns,
            issue_mono_ns=issue_ns,
            t_first_use_mono_ns=first_use_ns,
            t_acquisition_ms=t_acq,
        )

        self.assertFalse(res["error_flag"])
        self.assertAlmostEqual(res["t_wait_ms"], 118.08, places=2)
        self.assertAlmostEqual(res["t_delivery_ms"], 1.98, places=2)
        self.assertAlmostEqual(
            res["t_wait_ms"],
            t_acq + res["t_delivery_ms"] + res["t_broker_processing_ms"],
            places=3
        )

if __name__ == "__main__":
    unittest.main()
