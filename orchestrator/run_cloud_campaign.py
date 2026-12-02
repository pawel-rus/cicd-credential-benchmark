#!/usr/bin/env python3
"""
orchestrator/run_cloud_campaign.py
Wykonuje pełną kampanię badawczą (N=20 powtórzeń) z automatycznym wznawianiem (checkpointing).
Zoptymalizowany pod kątem metodologii naukowej i minimalizacji kosztów chmury:
  - Scenariusz BASELINE (c=1): 4 strategie rynkowe + BROKER_ECA_TS
  - Scenariusz CREDENTIAL_LIFECYCLE (c=1): 4 strategie rynkowe + BROKER_ECA_TS
  - Scenariusz THUNDERING_HERD (c in [5, 10, 25, 50, 75, 100]): PEŁNA MACIERZ ABLACYJNA (8 strategii)
  - Symetryczny --setup-delay (domyślnie 3.0s) we wszystkich scenariuszach, plus opcjonalny wariant 0s.
"""
import os
import sys
import time
import json
import argparse
import subprocess

STATE_FILE = "campaign_state.json"

# Strategie badane w baseline i lifecycle (4 rynkowe + wariant referencyjny brokera)
BASELINE_STRATEGIES = [
    "STATIC_BASELINE",
    "FEDERATED_OIDC",
    "VAULT_STATIC_KV",
    "VAULT_DYNAMIC_STS",
    "BROKER_ECA_TS",
]

# Pełna matryca ablacyjna badana pod współbieżnością (Thundering Herd)
THUNDERING_HERD_STRATEGIES = [
    "STATIC_BASELINE",
    "FEDERATED_OIDC",
    "VAULT_STATIC_KV",
    "VAULT_DYNAMIC_STS",
    "BROKER_ECA_TS",
    "BROKER_ECA",
    "BROKER_ON_DEMAND_TS",
    "BROKER_ON_DEMAND",
]

DEFAULT_CONCURRENCIES = [5, 10, 25, 50, 75, 100]
DEFAULT_RUNS = 20
DEFAULT_SETUP_DELAY = 3.0


def load_state():
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {"completed": []}
    return {"completed": []}


def save_state(completed_id):
    state = load_state()
    if completed_id not in state["completed"]:
        state["completed"].append(completed_id)
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)


def run_step(cmd_args, step_id):
    state = load_state()
    if step_id in state["completed"]:
        print(f"[SKIP] Step {step_id} already completed successfully.")
        return

    print(f"\n=======================================================")
    print(f"[*] RUNNING STEP: {step_id}")
    print(f"    CMD: {' '.join(cmd_args)}")
    print(f"=======================================================")

    max_retries = 3
    for attempt in range(1, max_retries + 1):
        try:
            subprocess.run(cmd_args, check=True)
            save_state(step_id)
            print(f"[✓] Step {step_id} completed successfully.")
            return
        except subprocess.CalledProcessError as e:
            print(f"[!] Warning: Step {step_id} failed on attempt {attempt}: {e}", file=sys.stderr)
            if attempt == max_retries:
                print(f"[FATAL] Step {step_id} failed after {max_retries} attempts. Aborting.", file=sys.stderr)
                sys.exit(1)
            time.sleep(10)


def main():
    parser = argparse.ArgumentParser(description="Cloud Experimental Campaign Runner with Checkpointing")
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS, help="Repetitions per configuration (default: 20)")
    parser.add_argument("--concurrencies", nargs="+", type=int, default=DEFAULT_CONCURRENCIES, help="Concurrency levels for thundering_herd")
    parser.add_argument("--setup-delay", type=float, default=DEFAULT_SETUP_DELAY, help="Simulated worker setup delay in seconds (default: 3.0)")
    parser.add_argument("--no-invalidate-cache", action="store_true", help="Disable cold-start JWKS cache invalidation on run 1")
    parser.add_argument("--fail-fast", action="store_true", help="Abort immediately on pipeline/micro-metric anomaly")
    args = parser.parse_args()

    py_bin = os.path.abspath("venv/bin/python3") if os.path.exists("venv/bin/python3") else sys.executable
    extra_flags = ["--setup-delay", str(args.setup_delay)]
    if args.no_invalidate_cache:
        extra_flags.append("--no-invalidate-cache")
    if args.fail_fast:
        extra_flags.append("--fail-fast")

    print("================================================================================")
    print("MASTER'S THESIS EXPERIMENTAL CAMPAIGN RUNNER")
    print(f"  Repetitions per configuration: N = {args.runs}")
    print(f"  Setup Delay (all scenarios):   {args.setup_delay} s")
    print(f"  Baseline & Lifecycle:          5 strategies (4 market + BROKER_ECA_TS)")
    print(f"  Thundering Herd:               8 strategies x {args.concurrencies}")
    print(f"  Checkpoint File:               {STATE_FILE}")
    print("================================================================================")

    # 1. Scenariusz BASELINE (c=1, N=runs dla strategii rynkowych + BROKER_ECA_TS)
    for strat in BASELINE_STRATEGIES:
        step_id = f"baseline_{strat}_sd{args.setup_delay}"
        cmd = [py_bin, "orchestrator/orchestrator.py", "--scenario", "baseline", "--strategy", strat, "--runs", str(args.runs)] + extra_flags
        run_step(cmd, step_id)

    # 2. Scenariusz CREDENTIAL_LIFECYCLE (c=1, N=runs dla strategii rynkowych + BROKER_ECA_TS)
    for strat in BASELINE_STRATEGIES:
        step_id = f"lifecycle_{strat}_sd{args.setup_delay}"
        cmd = [py_bin, "orchestrator/orchestrator.py", "--scenario", "credential_lifecycle", "--strategy", strat, "--runs", str(args.runs)] + extra_flags
        run_step(cmd, step_id)

    # 3. Scenariusz THUNDERING_HERD (c in concurrencies, N=runs dla PEŁNEJ macierzy ablacyjnej)
    for conc in args.concurrencies:
        for strat in THUNDERING_HERD_STRATEGIES:
            step_id = f"thundering_herd_c{conc}_{strat}_sd{args.setup_delay}"
            cmd = [py_bin, "orchestrator/orchestrator.py", "--scenario", "thundering_herd", "--concurrencies", str(conc), "--strategy", strat, "--runs", str(args.runs)] + extra_flags
            run_step(cmd, step_id)

    # 4. KROK KOŃCOWY: Scalanie wyników i generowanie wykresów
    print("\n================================================================================")
    print("[*] All campaign experiments completed! Finalizing and plotting data...")
    print("================================================================================")
    subprocess.run([py_bin, "orchestrator/merge_results.py", "--results-dir", "results"], check=True)
    subprocess.run([py_bin, "analysis/plot_benchmark_results.py", "--results-dir", "results", "--output-dir", "results/plots"], check=True)

    # 5. Pakowanie wyników do archiwum
    tar_cmd = ["tar", "-czvf", os.path.expanduser("~/results_cloud_final.tar.gz"), "-C", "results", "."]
    try:
        subprocess.run(tar_cmd, check=True)
        print("\n[✓] ALL DONE! Results packaged at ~/results_cloud_final.tar.gz")
    except Exception as e:
        print(f"[!] Warning: Could not package tar.gz: {e}")


if __name__ == "__main__":
    main()
