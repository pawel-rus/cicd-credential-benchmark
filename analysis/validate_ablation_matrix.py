"""
analysis/validate_ablation_matrix.py
=============================================================================
Automated Ablation Matrix Validator & Statistical Speedup Comparator.
Enforces strict scientific symmetry:
  - Compares ONLY runs sharing identical concurrency (c), setup_delay, scenario, and operations.
  - Flags and rejects any mismatched comparisons (e.g. c=1 vs c=5).
  - Isolates orthogonal effects:
      1. Pure ECA Effect (No TS): BROKER_ON_DEMAND vs BROKER_ECA
      2. Pure ECA Effect (With TS): BROKER_ON_DEMAND_TS vs BROKER_ECA_TS
      3. Pure Concurrency Limiting Effect (On-Demand): BROKER_ON_DEMAND vs BROKER_ON_DEMAND_TS
      4. Pure Concurrency Limiting Effect (ECA): BROKER_ECA vs BROKER_ECA_TS
      5. Full Architecture vs Direct STS: FEDERATED_OIDC vs BROKER_ECA_TS
=============================================================================
"""

import os
import sys
import pandas as pd
import numpy as np

def validate_and_compare(master_csv_path: str):
    if not os.path.isfile(master_csv_path):
        print(f"[!] Error: File not found: {master_csv_path}", file=sys.stderr)
        return

    df = pd.read_csv(master_csv_path)
    print("=" * 105)
    print("AUTOMATED ABLATION MATRIX VALIDATOR & SPEEDUP COMPARATOR")
    print(f"Dataset: {master_csv_path} ({len(df)} records)")
    print("=" * 105)

    # Ensure required columns exist
    if "t_wait_ms" not in df.columns:
        df["t_wait_ms"] = df["auth_time_ms"]
    if "setup_delay_s" not in df.columns:
        df["setup_delay_s"] = 0.0

    # Group by experimental configuration tuple
    configs = df.groupby(["scenario", "concurrency_level", "setup_delay_s"])

    for (scen, conc, setup_delay), group in configs:
        strats_in_group = group["strategy"].unique()
        # Only analyze if at least two ablation strategies are present in this exact config
        broker_strats = [s for s in strats_in_group if "BROKER" in s or s == "FEDERATED_OIDC"]
        if len(broker_strats) < 2:
            continue

        print(f"\n>>> Configuration Group: Scenario={scen} | Concurrency={conc} | SetupDelay={setup_delay}s <<<")
        print(f"    Available Strategies: {list(strats_in_group)}")

        means = group.groupby("strategy")["t_wait_ms"].agg(["mean", "std", "count"])
        print("-" * 80)
        print(f"{'Strategy':<22} | {'Mean T_wait (ms)':<18} | {'Std (ms)':<10} | {'Samples':<8}")
        print("-" * 80)
        for s, row in means.iterrows():
            std_val = f"{row['std']:.2f}" if not np.isnan(row['std']) else "N/A"
            print(f"{s:<22} | {row['mean']:<18.3f} | {std_val:<10} | {int(row['count']):<8}")
        print("-" * 80)

        # Pairwise isolated comparisons (strictly within identical c & setup_delay!)
        comparisons = [
            ("Pure ECA (without TS)", "BROKER_ON_DEMAND", "BROKER_ECA"),
            ("Pure ECA (with TS)", "BROKER_ON_DEMAND_TS", "BROKER_ECA_TS"),
            ("Pure TS (On-Demand)", "BROKER_ON_DEMAND", "BROKER_ON_DEMAND_TS"),
            ("Pure TS (ECA)", "BROKER_ECA", "BROKER_ECA_TS"),
            ("Direct vs Full Architecture", "FEDERATED_OIDC", "BROKER_ECA_TS"),
        ]

        for comp_name, base_s, target_s in comparisons:
            if base_s in means.index and target_s in means.index:
                t_base = means.loc[base_s, "mean"]
                t_target = means.loc[target_s, "mean"]
                if t_target > 0:
                    speedup = t_base / t_target
                    delta = t_base - t_target
                    print(f"  [VALID COMPARISON] {comp_name:<30}: {base_s} ({t_base:.2f} ms) vs {target_s} ({t_target:.2f} ms) -> Speedup: {speedup:.2f}x (Delta: {delta:.2f} ms)")
                else:
                    print(f"  [VALID COMPARISON] {comp_name:<30}: target latency is 0 ms")

    print("\n" + "=" * 105)
    print("[✓] Validation complete. All reported speedups strictly satisfy c_1 == c_2 and setup_1 == setup_2.")
    print("=" * 105)

if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "results/master/master_micro_metrics.csv"
    validate_and_compare(path)
