"""
benchmarks/bench_broker_client.py
Benchmark Worker for Novel Strategy: Pipeline-Integrated Credential Broker (PICB)
Supports both:
  - BROKER_ECA: Early Credential Acquisition (pre-fetching during setup/barrier wait)
  - BROKER_ON_DEMAND: Synchronous retrieval via broker (measuring pure proxy overhead)
Author: Paweł Rus (AGH University of Krakow)
"""

import os
import sys
import time
import json
import socket
import argparse
import resource
import tracemalloc
from datetime import datetime, timezone

from core_metrics import (
    execute_minio_s3_call,
    resolve_metric_filepath,
    save_micro_metric,
    synchronize_thundering_herd_barrier,
    MicroMetricRecord,
)

def send_uds_command(sock_path: str, payload: dict, timeout: float = 15.0) -> dict:
    """Sends a single JSON request to the Unix Domain Socket and reads the JSON response."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(sock_path)
        data = (json.dumps(payload) + "\n").encode("utf-8")
        s.sendall(data)

        buffer = b""
        while not buffer.endswith(b"\n"):
            chunk = s.recv(4096)
            if not chunk:
                break
            buffer += chunk

        if not buffer:
            return {"status": "ERROR", "message": "Empty response from broker socket"}
        return json.loads(buffer.decode("utf-8").strip())

def wait_for_broker_socket(sock_path: str, max_wait: float = 35.0) -> bool:
    """Waits until the broker socket exists and responds to a PING probe."""
    t_start = time.time()
    while time.time() - t_start < max_wait:
        if os.path.exists(sock_path):
            try:
                resp = send_uds_command(sock_path, {"cmd": "PING"}, timeout=2.0)
                if resp.get("status") == "PONG":
                    return True
            except Exception:
                pass
        time.sleep(0.02)
    return False

def run_benchmark(args):
    pipeline_id = args.pipeline_id or os.environ.get("CI_PIPELINE_ID", "0")
    job_id = args.job_id or os.environ.get("CI_JOB_ID", "0")
    results_dir = args.results_dir
    strategy = args.strategy.upper()

    shm_dir = "/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else "/tmp"
    sock_path = os.path.join(shm_dir, f"broker_{pipeline_id}.sock")

    csv_path = resolve_metric_filepath(
        results_base_dir=results_dir,
        scenario=args.scenario,
        strategy=strategy,
        concurrency_level=args.concurrency,
        pipeline_id=pipeline_id,
        job_id=job_id,
    )

    print(f"[bench_broker_client] Run ID: {args.test_run_id} | Strategy: {strategy} | Scenario: {args.scenario} | Concurrency: {args.concurrency}")
    print(f"[bench_broker_client] UDS Path: {sock_path}")
    print(f"[bench_broker_client] Target Output: {csv_path}")

    # Step 1: Wait for broker socket rendezvous
    if not wait_for_broker_socket(sock_path, max_wait=90.0):
        print(f"[bench_broker_client] ERROR: Broker socket {sock_path} did not become ready within 90s!", file=sys.stderr)
        sys.exit(1)

    jwt_token = os.environ.get(args.jwt_env, "")
    if not jwt_token:
        print(f"[bench_broker_client] WARNING: Environment variable {args.jwt_env} is empty!", file=sys.stderr)

    # -----------------------------------------------------------------
    # STEP 2 (ECA MODE): Early Credential Acquisition Registration
    # -----------------------------------------------------------------
    if "ECA" in strategy or strategy == "BROKER":
        print(f"[bench_broker_client] Phase 0: Registering early ACQUIRE with broker before setup/barrier...")
        try:
            acq_resp = send_uds_command(sock_path, {
                "cmd": "ACQUIRE",
                "job_id": job_id,
                "jwt": jwt_token
            }, timeout=10.0)
            if acq_resp.get("status") != "ACCEPTED":
                print(f"[bench_broker_client] Warning: Early ACQUIRE returned: {acq_resp}", file=sys.stderr)
        except Exception as e:
            print(f"[bench_broker_client] Early ACQUIRE Exception: {e}", file=sys.stderr)
    else:
        print(f"[bench_broker_client] On-Demand mode: Skipping early ACQUIRE (credentials requested synchronously at T_needed)")

    # Simulated worker initialization / dependency restore / build time
    if args.setup_delay > 0:
        print(f"[bench_broker_client] Simulating job setup/dependency phase ({args.setup_delay}s)...")
        time.sleep(args.setup_delay)

    # Synchronize all concurrent workers in RAM before timed execution begins
    if args.scenario == "thundering_herd" and args.concurrency > 1:
        synchronize_thundering_herd_barrier(pipeline_id, args.concurrency)

    # -----------------------------------------------------------------
    # STEP 3: Timed Execution Loop
    # -----------------------------------------------------------------
    for iteration in range(1, args.iterations + 1):
        if iteration > 1 and args.lifecycle_delay > 0 and args.scenario in ["credential_lifecycle", "lifecycle", "high_freq"]:
            print(f"[bench_broker_client] Simulating workload delay between phases ({args.lifecycle_delay}s)...")
            time.sleep(args.lifecycle_delay)

        timestamp = datetime.now(timezone.utc).isoformat()
        usage_start = resource.getrusage(resource.RUSAGE_SELF)
        is_cold_start = (os.environ.get("IS_COLD_START", "false").lower() in ["true", "1"]) and (iteration == 1)

        # -------------------------------------------------------------
        # STEP 3A: RETRIEVE CREDENTIALS FROM BROKER VIA UDS (/dev/shm)
        # -------------------------------------------------------------
        queue_wait_ms = 0.0
        tracemalloc.start()
        t_needed_mono_ns = time.monotonic_ns()
        t_auth_start = time.perf_counter_ns()

        is_renewal = (iteration > 1 and args.scenario in ["credential_lifecycle", "lifecycle", "high_freq"])
        retrieve_payload = {
            "cmd": "RETRIEVE",
            "job_id": job_id,
            "jwt": jwt_token,
            "renew": is_renewal,
        }
        resp = send_uds_command(sock_path, retrieve_payload, timeout=30.0)

        t_received_mono_ns = time.monotonic_ns()
        t_auth_end = time.perf_counter_ns()
        t_wait_ms = (t_received_mono_ns - t_needed_mono_ns) / 1_000_000.0
        _, peak_heap_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        auth_heap_kb = round(peak_heap_bytes / 1024.0, 3)

        status = resp.get("status", "")
        creds = resp.get("credentials", {})
        acq_ms = float(resp.get("acquisition_ms", resp.get("early_acq_ms", 0.0)))
        jwt_verify_ms = float(resp.get("jwt_verify_ms", 0.0))
        ready_mono_ns = int(resp.get("ready_mono_ns", 0))
        issue_mono_ns = int(resp.get("issue_mono_ns", 0))
        issue_utc_str = resp.get("issue_utc", "")
        ttl_seconds = float(resp.get("ttl_seconds", 900.0))

        # Latency decomposition & ECA efficiency calculation
        t_acquisition_ms = acq_ms
        if ready_mono_ns > 0 and ready_mono_ns <= t_needed_mono_ns:
            # Credentials were ready before worker requested them (ECA hit)
            credential_buffer_residence_ms = (t_needed_mono_ns - ready_mono_ns) / 1_000_000.0
            t_broker_processing_ms = min(jwt_verify_ms, t_wait_ms) if jwt_verify_ms > 0 else 0.0
            t_delivery_ms = max(0.0, t_wait_ms - t_broker_processing_ms)
        else:
            # On-demand fetch or worker requested before background STS finished (ECA miss)
            credential_buffer_residence_ms = 0.0
            t_delivery_ms = max(0.001, (t_received_mono_ns - ready_mono_ns) / 1_000_000.0) if ready_mono_ns > 0 else 0.3
            t_broker_processing_ms = max(jwt_verify_ms, max(0.0, t_wait_ms - t_acquisition_ms - t_delivery_ms))

        access_key = creds.get("access_key", "")
        secret_key = creds.get("secret_key", "")
        session_token = creds.get("session_token", "")

        auth_error = (status != "OK" or not access_key or not secret_key or not session_token)
        if auth_error:
            print(f"[bench_broker_client] AUTH ERROR from broker! Resp: {resp}", file=sys.stderr)

        # -------------------------------------------------------------
        # STEP 3B: TARGET CALL (MinIO S3 ListBuckets with Session Token)
        # -------------------------------------------------------------
        t_first_use_mono_ns = time.monotonic_ns()
        t_first_use_utc = datetime.now(timezone.utc).isoformat()
        if issue_mono_ns > 0:
            credential_age_at_first_use_ms = max(0.0, (t_first_use_mono_ns - issue_mono_ns) / 1_000_000.0)
        else:
            credential_age_at_first_use_ms = 0.0
        credential_ttl_ms = ttl_seconds * 1000.0
        credential_remaining_ttl_at_first_use_ms = max(0.0, credential_ttl_ms - credential_age_at_first_use_ms)

        target_res = execute_minio_s3_call(
            endpoint=args.minio_endpoint,
            access_key=access_key,
            secret_key=secret_key,
            session_token=session_token,
        )

        # -------------------------------------------------------------
        # STEP 3C: KERNEL RESOURCE ACCOUNTING
        # -------------------------------------------------------------
        usage_end = resource.getrusage(resource.RUSAGE_SELF)
        cpu_user_ms = (usage_end.ru_utime - usage_start.ru_utime) * 1000.0
        cpu_sys_ms = (usage_end.ru_stime - usage_start.ru_stime) * 1000.0
        ram_peak_kb = usage_end.ru_maxrss

        total_op_time_ms = t_wait_ms + target_res.latency_ms
        total_bytes_sent = target_res.bytes_sent
        total_bytes_received = target_res.bytes_received
        final_error = auth_error or target_res.error_flag

        target_http_requests = target_res.requests_count
        auth_http_requests = 0  # Client sends 0 HTTP requests for auth (uses local UDS IPC!)
        total_http_requests = auth_http_requests + target_http_requests

        record = MicroMetricRecord(
            timestamp=timestamp,
            test_run_id=args.test_run_id,
            strategy=strategy,
            scenario=args.scenario,
            concurrency_level=args.concurrency,
            pipeline_id=pipeline_id,
            job_id=job_id,
            iteration=iteration,
            auth_login_ms=round(t_wait_ms, 4),
            secret_gen_ms=round(t_acquisition_ms, 4),
            auth_time_ms=round(t_wait_ms, 4),
            target_call_time_ms=round(target_res.latency_ms, 4),
            total_op_time_ms=round(total_op_time_ms, 4),
            cpu_user_ms=round(cpu_user_ms, 4),
            cpu_sys_ms=round(cpu_sys_ms, 4),
            ram_peak_kb=ram_peak_kb,
            auth_heap_kb=auth_heap_kb,
            bytes_sent=total_bytes_sent,
            bytes_received=total_bytes_received,
            http_status=target_res.http_status if not auth_error else 500,
            auth_http_requests=auth_http_requests,
            target_http_requests=target_http_requests,
            total_http_requests=total_http_requests,
            is_cold_start=is_cold_start,
            error_flag=final_error,
            t_acquisition_ms=round(t_acquisition_ms, 4),
            t_semaphore_wait_ms=round(queue_wait_ms, 4),
            t_delivery_ms=round(t_delivery_ms, 4),
            t_broker_processing_ms=round(t_broker_processing_ms, 4),
            t_wait_ms=round(t_wait_ms, 4),
            credential_age_ms=round(credential_age_at_first_use_ms, 4),
            setup_delay_s=round(args.setup_delay, 4),
            credential_buffer_residence_ms=round(credential_buffer_residence_ms, 4),
            credential_age_at_first_use_ms=round(credential_age_at_first_use_ms, 4),
            credential_ttl_ms=round(credential_ttl_ms, 4),
            credential_remaining_ttl_at_first_use_ms=round(credential_remaining_ttl_at_first_use_ms, 4),
            credential_issue_timestamp=issue_utc_str,
            credential_first_use_timestamp=t_first_use_utc,
        )

        save_micro_metric(csv_path, record)

    # -----------------------------------------------------------------
    # STEP 4: Notify broker of task completion (DONE)
    # -----------------------------------------------------------------
    try:
        send_uds_command(sock_path, {"cmd": "DONE", "job_id": job_id}, timeout=5.0)
    except Exception as e:
        print(f"[bench_broker_client] Warning: Failed to send DONE to broker: {e}", file=sys.stderr)

    print(f"[bench_broker_client] Completed {args.iterations} iteration(s) successfully.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Micro-benchmark: Pipeline-Integrated Credential Broker Client")
    parser.add_argument("--strategy", default="BROKER_ECA_TS", choices=["BROKER_ECA_TS", "BROKER_ECA", "BROKER_ON_DEMAND_TS", "BROKER_ON_DEMAND", "BROKER"])
    parser.add_argument("--test-run-id", default="manual_run")
    parser.add_argument("--scenario", default="baseline", choices=["baseline", "credential_lifecycle", "lifecycle", "high_freq", "thundering_herd", "real_world"])
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--iterations", type=int, default=1)
    parser.add_argument("--lifecycle-delay", type=float, default=5.0)
    parser.add_argument("--setup-delay", type=float, default=0.0, help="Simulated setup/dependency download delay in seconds")
    parser.add_argument("--minio-endpoint", default=os.environ.get("MINIO_ENDPOINT", "http://minio:9000"))
    parser.add_argument("--jwt-env", default="GITLAB_OIDC_TOKEN")
    parser.add_argument("--pipeline-id", default=None)
    parser.add_argument("--job-id", default=None)
    parser.add_argument("--results-dir", default=os.environ.get("RESULTS_DIR", "/results"))

    args = parser.parse_args()
    run_benchmark(args)
