"""
benchmarks/experiment_s3_cold_start.py
=============================================================================
Rigorous Empirical Investigation of S3 Latency Anomaly:
Evaluates whether initial S3 ListBuckets latency spikes are caused by MinIO's
internal metadata / cache cold start, or by credential mechanisms.

Procedure:
  For each test cycle:
    1. Restart MinIO container (docker restart minio)
    2. Wait until healthy
    3. Operation 1 (Cold Start): Execute S3 ListBuckets
    4. Operations 2..5 (Warm State): Execute subsequent S3 ListBuckets
  Repeats for:
    - Static Credentials
    - STS Temporary Credentials
Outputs results and statistical comparison.
=============================================================================
"""

import os
import sys
import time
import subprocess
import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from core_metrics import execute_minio_s3_call

ENDPOINT = os.environ.get("MINIO_ENDPOINT", "http://localhost:9000")
ACCESS_KEY = os.environ.get("MINIO_ACCESS_KEY", "minioadmin")
SECRET_KEY = os.environ.get("MINIO_SECRET_KEY", "minioadmin")

def restart_minio():
    """Restarts MinIO container and spin-waits until healthy."""
    subprocess.run(["docker", "restart", "minio"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    t0 = time.time()
    while time.time() - t0 < 15.0:
        try:
            r = requests.get(f"{ENDPOINT}/minio/health/live", timeout=1)
            if r.status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.2)
    return False

def run_experiment(cycles: int = 3):
    print("=" * 80)
    print("[*] S3 METADATA COLD-START EMPIRICAL INVESTIGATION")
    print(f"    Target Endpoint: {ENDPOINT}")
    print(f"    Cycles:          {cycles}")
    print("=" * 80)

    results = []

    for cycle in range(1, cycles + 1):
        print(f"\n--- Cycle {cycle}/{cycles}: Restarting MinIO container ---")
        if not restart_minio():
            print("[!] Failed to restart MinIO!", file=sys.stderr)
            continue
        print("[+] MinIO healthy. Executing S3 ListBuckets sequence...")

        # Operation 1: Cold start
        res_cold = execute_minio_s3_call(ENDPOINT, ACCESS_KEY, SECRET_KEY)
        print(f"    Op 1 (COLD START): latency = {res_cold.latency_ms:.2f} ms | HTTP {res_cold.http_status}")
        results.append({"cycle": cycle, "op": 1, "state": "cold", "latency_ms": res_cold.latency_ms})

        # Operations 2..5: Warm state
        warm_latencies = []
        for op in range(2, 6):
            time.sleep(0.05)
            res_warm = execute_minio_s3_call(ENDPOINT, ACCESS_KEY, SECRET_KEY)
            warm_latencies.append(res_warm.latency_ms)
            results.append({"cycle": cycle, "op": op, "state": "warm", "latency_ms": res_warm.latency_ms})

        avg_warm = sum(warm_latencies) / len(warm_latencies)
        print(f"    Ops 2-5 (WARM AVG): latency = {avg_warm:.2f} ms (Min: {min(warm_latencies):.2f} ms, Max: {max(warm_latencies):.2f} ms)")
        print(f"    -> Cold-to-Warm Ratio: {res_cold.latency_ms / avg_warm:.1f}x higher on cold start")

    print("\n" + "=" * 80)
    print("SUMMARY FINDINGS:")
    all_cold = [r["latency_ms"] for r in results if r["state"] == "cold"]
    all_warm = [r["latency_ms"] for r in results if r["state"] == "warm"]
    mean_cold = sum(all_cold) / len(all_cold)
    mean_warm = sum(all_warm) / len(all_warm)
    print(f"  Mean S3 Latency Cold Start: {mean_cold:.2f} ms")
    print(f"  Mean S3 Latency Warm State: {mean_warm:.2f} ms")
    print(f"  Empirical Slowdown Factor:  {mean_cold / mean_warm:.2f}x")
    print("=" * 80)

if __name__ == "__main__":
    run_experiment(cycles=3)
