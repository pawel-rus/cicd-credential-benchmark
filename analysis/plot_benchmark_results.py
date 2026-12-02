#!/usr/bin/env python3
"""
analysis/plot_benchmark_results.py
=============================================================================
Akademicki pakiet wizualizacji wyników empirycznych do pracy magisterskiej
(AGH, Wydział Informatyki). Zgodny ze standardami publikacyjnymi IEEE / AGH.

Generuje grafikę wektorową (SVG, PDF do LaTeX-a) oraz rastrową (PNG 300 DPI):
  1. plot_01_credential_lifecycle: Cykl życia poświadczeń (Pobranie vs Odnowienie)
  2. plot_02_concurrency_scalability: Skalowalność pod obciążeniem (Thundering Herd)
  3. plot_03_tail_latency_percentiles: Analiza ogona rozkładu (Średnia, P95, P99)
  4. plot_04_target_s3_latency: Wpływ uwierzytelniania na operację docelową S3
  5. plot_05_client_resource_footprint: Narzut pamięci sterty i czasu CPU runnera
  6. plot_06_server_telemetry_macro: Telemetria serwerów z Prometheusa (CPU i RAM)
  7. plot_07_network_wire_traffic: Efektywność protokołów (bajty L7 i zapytania HTTP)
  8. plot_08_master_combined_grid: Zestawienie zbiorcze 2x2 do publikacji / prezentacji
  9. plot_09_broker_acceleration_comparison: Przyspieszenie PICB ECA vs Direct OIDC
  10. plot_10_ablation_matrix_breakdown: Analiza ablacyjna 4 mechanizmów Brokera
  11. plot_11_setup_delay_sensitivity: Wpływ okna przygotowawczego na maskowanie latencji
=============================================================================
"""

import os
import sys
import argparse
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
from matplotlib.ticker import FuncFormatter

# ===========================================================================
# KONFIGURACJA TYTUŁÓW WYKRESÓW (PREZENTACJA VS PRACA W LATEX)
# ===========================================================================
# Ustaw SHOW_CHART_TITLES = True, jeśli generujesz slajdy do prezentacji.
# Zmień na SHOW_CHART_TITLES = False, gdy kompilujesz pracę w LaTeX-u
# (wtedy podpis pod rysunkiem w \caption{...} pełni rolę tytułu).
SHOW_CHART_TITLES = True


# ===========================================================================
# 1. PALETA KOLORÓW I NAZEWNICTWO STRATEGII (JĘZYK POLSKI)
# ===========================================================================
STRATEGIES = {
    "STATIC_BASELINE": {
        "name": "Statyczne poświadczenia (Baseline)",
        "short_name": "Statyczne",
        "color": "#4b5563",     # Ciemnoszary
        "marker": "o",
        "linestyle": "-",
    },
    "FEDERATED_OIDC": {
        "name": "Bezpośrednia federacja OIDC (MinIO STS)",
        "short_name": "Direct OIDC",
        "color": "#2563eb",     # Niebieski
        "marker": "s",
        "linestyle": "-",
    },
    "VAULT_STATIC_KV": {
        "name": "HashiCorp Vault (Statyczny KV v2)",
        "short_name": "Vault KV",
        "color": "#d97706",     # Bursztynowy / Pomarańczowy
        "marker": "^",
        "linestyle": "-",
    },
    "VAULT_DYNAMIC_STS": {
        "name": "HashiCorp Vault (Dynamiczny STS)",
        "short_name": "Vault STS",
        "color": "#7c3aed",     # Fioletowy
        "marker": "D",
        "linestyle": "-",
    },
    "BROKER_ECA_TS": {
        "name": "Broker potokowy PICB (ECA + Traffic Shaping)",
        "short_name": "PICB (ECA+TS)",
        "color": "#059669",     # Szmaragdowa zieleń
        "marker": "*",
        "linestyle": "-",
    },
    "BROKER_ECA": {
        "name": "Broker potokowy PICB (Tylko ECA, bez TS)",
        "short_name": "PICB (ECA)",
        "color": "#10b981",     # Morska zieleń
        "marker": "p",
        "linestyle": "-",
    },
    "BROKER_ON_DEMAND_TS": {
        "name": "Broker potokowy PICB (On-Demand + TS)",
        "short_name": "PICB (OD+TS)",
        "color": "#0d9488",     # Cyjan ciemny
        "marker": "v",
        "linestyle": "--",
    },
    "BROKER_ON_DEMAND": {
        "name": "Broker potokowy PICB (On-Demand, bez TS)",
        "short_name": "PICB (On-Demand)",
        "color": "#06b6d4",     # Cyjan jasny
        "marker": "x",
        "linestyle": ":",
    },
}

# 5 głównych strategii rynkowych (do czystego porównania w rozdziałach głównych)
MAIN_STRATEGIES = [
    "STATIC_BASELINE",
    "FEDERATED_OIDC",
    "VAULT_STATIC_KV",
    "VAULT_DYNAMIC_STS",
    "BROKER_ECA_TS",
]

STYLE_CONFIG = {
    'font.size': 11,
    'axes.labelsize': 12,
    'axes.titlesize': 13,
    'xtick.labelsize': 10,
    'ytick.labelsize': 10,
    'legend.fontsize': 10,
    'figure.titlesize': 15,
    'font.family': 'sans-serif',
    'font.sans-serif': ['DejaVu Sans', 'Helvetica', 'Arial'],
    'axes.edgecolor': '#333333',
    'axes.linewidth': 0.9,
    'grid.alpha': 0.35,
    'grid.color': '#d1d5db',
    'grid.linestyle': '--',
}


def apply_plot_style():
    plt.rcParams.update(STYLE_CONFIG)


def save_multiformat_figure(fig, base_path: str):
    """Zapisuje wykres w formatach SVG, PDF (wektorowy LaTeX) oraz PNG 300 DPI."""
    os.makedirs(os.path.dirname(base_path), exist_ok=True)
    fig.savefig(f"{base_path}.svg", format='svg', bbox_inches='tight')
    fig.savefig(f"{base_path}.pdf", format='pdf', bbox_inches='tight')
    fig.savefig(f"{base_path}.png", format='png', dpi=300, bbox_inches='tight')
    print(f"  [+] Wygenerowano: {os.path.basename(base_path)} (.svg, .pdf, .png)")


# ===========================================================================
# 2. GENERATORY WYKRESÓW
# ===========================================================================

def plot_01_credential_lifecycle(df_micro: pd.DataFrame, out_dir: str):
    """
    Rysunek 1: Cykl życia poświadczeń - Faza 1 (Pobranie początkowe) vs Faza 2 (Odnowienie).
    Porównuje 5 głównych strategii rynkowych.
    """
    df = df_micro[df_micro["scenario"].isin(["credential_lifecycle", "lifecycle"])].copy()
    if df.empty:
        return

    # Tylko 5 głównych strategii
    strategies = [s for s in MAIN_STRATEGIES if s in df["strategy"].unique()]
    if not strategies:
        strategies = [s for s in STRATEGIES.keys() if s in df["strategy"].unique()]

    fig, ax = plt.subplots(figsize=(9.5, 5.8))
    x = np.arange(len(strategies))
    width = 0.35

    p1_means, p2_means = [], []
    p1_stds, p2_stds = [], []

    for s in strategies:
        d1 = df[(df["strategy"] == s) & (df["iteration"] == 1)]["auth_time_ms"]
        d2 = df[(df["strategy"] == s) & (df["iteration"] == 2)]["auth_time_ms"]
        p1_means.append(d1.mean() if not d1.empty else 0.0)
        p2_means.append(d2.mean() if not d2.empty else 0.0)
        p1_stds.append(d1.std() if len(d1) > 1 else 0.0)
        p2_stds.append(d2.std() if len(d2) > 1 else 0.0)

    bars1 = ax.bar(x - width/2, p1_means, width, yerr=p1_stds, capsize=4,
                   label="Faza 1: Pobranie początkowe ($T_0$)", color="#3b82f6", edgecolor="#1e3a8a", alpha=0.9)
    bars2 = ax.bar(x + width/2, p2_means, width, yerr=p2_stds, capsize=4,
                   label="Faza 2: Odnowienie poświadczeń ($T_1$)", color="#10b981", edgecolor="#065f46", alpha=0.9)

    ax.set_ylabel("Czas uwierzytelniania [ms]", fontweight='bold')
    if SHOW_CHART_TITLES:
        ax.set_title("Cykl życia poświadczeń: Pobranie początkowe vs Odnowienie w trakcie zadania",
                     fontweight='bold', pad=12)
    ax.set_xticks(x)
    ax.set_xticklabels([STRATEGIES[s]["short_name"] for s in strategies], fontweight='bold')
    ax.grid(axis='y', zorder=0)
    ax.tick_params(axis='both', which='both', direction='out', length=5, width=1.0)
    ax.legend(loc="upper right", frameon=True, facecolor='white', edgecolor='#e0e0e0')

    # Etykiety słupków z wartościami
    for i in range(len(strategies)):
        v1 = p1_means[i]
        v2 = p2_means[i]
        y_pos1 = max(v1 + (p1_stds[i] or 0) + 0.5, 1.2)
        y_pos2 = max(v2 + (p2_stds[i] or 0) + 0.5, 1.2)
        ax.text(x[i] - width/2, y_pos1, f"{v1:.2f} ms", ha='center', va='bottom', fontsize=8.5, fontweight='bold')
        ax.text(x[i] + width/2, y_pos2, f"{v2:.2f} ms", ha='center', va='bottom', fontsize=8.5, fontweight='bold')

    plt.tight_layout()
    save_multiformat_figure(fig, os.path.join(out_dir, "plot_01_credential_lifecycle"))
    plt.close(fig)


def plot_02_concurrency_scalability(df_micro: pd.DataFrame, out_dir: str):
    """
    Rysunek 2: Skalowalność uwierzytelniania pod obciążeniem (Thundering Herd).
    Zestawia 5 głównych strategii rynkowych w skali logarytmicznej z odchyleniem std.
    """
    df = df_micro[df_micro["scenario"].isin(["baseline", "thundering_herd"])].copy()
    concs = sorted(df["concurrency_level"].astype(int).unique())
    if len(concs) <= 1:
        return

    fig, ax = plt.subplots(figsize=(9.5, 6.0))

    # Tylko 5 głównych strategii rynkowych, aby zachować czytelność
    for s_key in MAIN_STRATEGIES:
        if s_key not in df["strategy"].unique():
            continue
        meta = STRATEGIES[s_key]
        s_data = df[df["strategy"] == s_key]

        grouped = s_data.groupby("concurrency_level")["auth_time_ms"]
        means = grouped.mean().reindex(concs)
        stds = grouped.std().fillna(0.0).reindex(concs)

        ax.errorbar(
            concs, means.values, yerr=stds.values,
            label=meta["name"], color=meta["color"],
            fmt=f"{meta['marker']}{meta['linestyle']}",
            linewidth=2.2, markersize=7, markeredgecolor='white', markeredgewidth=1.2,
            capsize=4.5, elinewidth=1.4, alpha=0.95
        )

    ax.set_xlabel("Poziom współbieżności potoku ($c$) [liczba równoległych zadań]", fontweight='bold')
    ax.set_ylabel("Czas wstrzymania zadania CI/CD [ms] (skala logarytmiczna)", fontweight='bold')
    if SHOW_CHART_TITLES:
        ax.set_title("Skalowalność mechanizmów uwierzytelniania pod obciążeniem (Thundering Herd)",
                     fontweight='bold', pad=12)
    ax.set_xticks(concs)
    ax.get_xaxis().set_major_formatter(plt.ScalarFormatter())

    ax.set_yscale('log')
    ax.yaxis.set_major_formatter(FuncFormatter(lambda y, _: f"{y:g}"))
    ax.yaxis.set_minor_locator(plt.NullLocator())

    ax.grid(True, zorder=0)
    ax.tick_params(axis='both', which='both', direction='out', length=5.5, width=1.1, colors='#333333')
    ax.legend(loc="upper left", frameon=True, facecolor='white', edgecolor='#e0e0e0')

    plt.tight_layout()
    save_multiformat_figure(fig, os.path.join(out_dir, "plot_02_concurrency_scalability"))
    plt.close(fig)


def plot_03_tail_latency_percentiles(df_micro: pd.DataFrame, out_dir: str):
    """
    Rysunek 3: Analiza ogona rozkładu (Średnia, P95, P99) przy maksymalnej współbieżności.
    """
    max_c = df_micro["concurrency_level"].astype(int).max()
    df_max = df_micro[(df_micro["concurrency_level"].astype(int) == max_c) & (df_micro["scenario"] == "thundering_herd")].copy()
    if df_max.empty:
        df_max = df_micro[df_micro["scenario"] == "thundering_herd"].copy()
        if df_max.empty:
            return

    # Tylko 5 głównych strategii
    strategies = [s for s in MAIN_STRATEGIES if s in df_max["strategy"].unique()]
    if not strategies:
        strategies = [s for s in STRATEGIES.keys() if s in df_max["strategy"].unique()]

    x = np.arange(len(strategies))
    width = 0.25

    avg_vals, p95_vals, p99_vals = [], [], []
    for s in strategies:
        vals = df_max[df_max["strategy"] == s]["auth_time_ms"].dropna()
        avg_vals.append(vals.mean() if not vals.empty else 0.0)
        p95_vals.append(np.percentile(vals, 95) if not vals.empty else 0.0)
        p99_vals.append(np.percentile(vals, 99) if not vals.empty else 0.0)

    fig, ax = plt.subplots(figsize=(9.5, 6.0))

    ax.bar(x - width, avg_vals, width, label="Średnia (Mean)", color="#3b82f6", edgecolor="black", alpha=0.9)
    ax.bar(x, p95_vals, width, label="95. percentyl (P95)", color="#f59e0b", edgecolor="black", alpha=0.9)
    ax.bar(x + width, p99_vals, width, label="99. percentyl (P99 - ogon)", color="#ef4444", edgecolor="black", alpha=0.9)

    ax.set_ylabel(f"Czas uwierzytelniania [ms] przy $c={max_c}$ (skala log)", fontweight='bold')
    if SHOW_CHART_TITLES:
        ax.set_title(f"Przewidywalność opóźnień w ogonie rozkładu pod obciążeniem ($c={max_c}$)",
                     fontweight='bold', pad=12)
    ax.set_xticks(x)
    ax.set_xticklabels([STRATEGIES[s]["short_name"] for s in strategies], fontweight='bold')

    ax.set_yscale('log')
    ax.yaxis.set_major_formatter(FuncFormatter(lambda y, _: f"{y:g}"))
    ax.yaxis.set_minor_locator(plt.NullLocator())

    ax.grid(axis='y', zorder=0)
    ax.tick_params(axis='both', which='both', direction='out', length=5, width=1.0)
    ax.legend(loc="upper left", frameon=True, facecolor='white', edgecolor='#e0e0e0')

    # Wypisanie wartości P99
    for i in range(len(strategies)):
        ax.text(x[i] + width, p99_vals[i] * 1.15, f"{p99_vals[i]:.1f} ms",
                ha='center', va='bottom', fontsize=8, fontweight='bold', color="#b91c1c")

    plt.tight_layout()
    save_multiformat_figure(fig, os.path.join(out_dir, "plot_03_tail_latency_percentiles"))
    plt.close(fig)


def plot_04_target_s3_latency(df_micro: pd.DataFrame, out_dir: str):
    """
    Rysunek 4: Wpływ mechanizmu poświadczeń na czas operacji w MinIO S3 (ListBuckets).
    """
    df = df_micro[df_micro["scenario"].isin(["baseline", "thundering_herd"])].copy()
    concs = sorted(df["concurrency_level"].astype(int).unique())
    if len(concs) <= 1:
        return

    fig, ax = plt.subplots(figsize=(9.5, 5.8))

    for s_key in MAIN_STRATEGIES:
        if s_key not in df["strategy"].unique():
            continue
        meta = STRATEGIES[s_key]
        s_data = df[df["strategy"] == s_key]

        grouped = s_data.groupby("concurrency_level")["target_call_time_ms"]
        means = grouped.mean().reindex(concs)
        stds = grouped.std().fillna(0.0).reindex(concs)

        ax.errorbar(
            concs, means.values, yerr=stds.values,
            label=meta["name"], color=meta["color"],
            fmt=f"{meta['marker']}{meta['linestyle']}",
            linewidth=2.0, markersize=6.5, markeredgecolor='white', markeredgewidth=1.1,
            capsize=4.0, elinewidth=1.3, alpha=0.9
        )

    ax.set_xlabel("Poziom współbieżności potoku ($c$) [liczba zadań]", fontweight='bold')
    ax.set_ylabel("Czas wykonania operacji docelowej S3 [ms]", fontweight='bold')
    if SHOW_CHART_TITLES:
        ax.set_title("Wpływ współbieżności uwierzytelniania na czas operacji w MinIO S3 (ListBuckets)",
                     fontweight='bold', pad=12)
    ax.set_xticks(concs)
    ax.get_xaxis().set_major_formatter(plt.ScalarFormatter())
    ax.grid(True, zorder=0)
    ax.tick_params(axis='both', which='both', direction='out', length=5, width=1.0)
    ax.legend(loc="upper left", frameon=True, facecolor='white', edgecolor='#e0e0e0')

    plt.tight_layout()
    save_multiformat_figure(fig, os.path.join(out_dir, "plot_04_target_s3_latency"))
    plt.close(fig)


def plot_05_client_resource_footprint(df_micro: pd.DataFrame, out_dir: str):
    """
    Rysunek 5: Zużycie zasobów procesu runnera - Alokacja sterty (tracemalloc) i czas CPU.
    """
    df = df_micro.copy()
    strategies = [s for s in MAIN_STRATEGIES if s in df["strategy"].unique()]
    if not strategies:
        strategies = [s for s in STRATEGIES.keys() if s in df["strategy"].unique()]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5.2))
    x = np.arange(len(strategies))
    colors = [STRATEGIES[s]["color"] for s in strategies]

    # Panel 1: Alokacja pamięci sterty
    heap_means = [df[df["strategy"] == s]["auth_heap_kb"].mean() for s in strategies]
    bars1 = ax1.bar(x, heap_means, color=colors, edgecolor="black", alpha=0.88, width=0.5)
    ax1.set_ylabel("Pamięć sterty Pythona [KiB]", fontweight='bold')
    if SHOW_CHART_TITLES:
        ax1.set_title("A: Narzut pamięci sterty procesu roboczego (tracemalloc)", fontweight='bold', pad=10)
    ax1.set_xticks(x)
    ax1.set_xticklabels([STRATEGIES[s]["short_name"] for s in strategies], fontweight='bold')
    ax1.grid(axis='y', zorder=0)

    for bar in bars1:
        h = bar.get_height()
        ax1.text(bar.get_x() + bar.get_width()/2., h + 2.0, f"{h:.1f} KiB", ha='center', va='bottom', fontsize=9, fontweight='bold')

    # Panel 2: Czas CPU User + System
    cpu_user = [df[df["strategy"] == s]["cpu_user_ms"].mean() for s in strategies]
    cpu_sys = [df[df["strategy"] == s]["cpu_sys_ms"].mean() for s in strategies]

    ax2.bar(x, cpu_user, width=0.5, label="Czas procesora (User)", color="#3b82f6", edgecolor="black", alpha=0.9)
    ax2.bar(x, cpu_sys, width=0.5, bottom=cpu_user, label="Czas procesora jądra (Sys)", color="#f59e0b", edgecolor="black", alpha=0.9)

    ax2.set_ylabel("Zużycie czasu CPU [ms]", fontweight='bold')
    if SHOW_CHART_TITLES:
        ax2.set_title("B: Zużycie czasu CPU runnera (User vs Kernel Sys)", fontweight='bold', pad=10)
    ax2.set_xticks(x)
    ax2.set_xticklabels([STRATEGIES[s]["short_name"] for s in strategies], fontweight='bold')
    ax2.grid(axis='y', zorder=0)
    ax2.legend(loc="upper right", frameon=True, facecolor='white', edgecolor='#e0e0e0')

    for i in range(len(strategies)):
        tot = cpu_user[i] + cpu_sys[i]
        ax2.text(x[i], tot + 0.3, f"{tot:.1f} ms", ha='center', va='bottom', fontsize=9, fontweight='bold')

    plt.tight_layout()
    save_multiformat_figure(fig, os.path.join(out_dir, "plot_05_client_resource_footprint"))
    plt.close(fig)


def plot_06_server_telemetry_macro(df_macro: pd.DataFrame, out_dir: str):
    """
    Rysunek 6: Telemetria kontenerów serwerowych z Prometheusa (CPU & RAM).
    """
    if df_macro.empty:
        return

    df_th = df_macro[df_macro["scenario"].isin(["baseline", "thundering_herd"])].copy()
    concs = sorted(df_th["concurrency_level"].astype(int).unique())
    if len(concs) <= 1:
        return

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5.5))

    # Panel A: Szczytowe zużycie CPU serwerów
    for s_key in ["FEDERATED_OIDC", "VAULT_STATIC_KV", "VAULT_DYNAMIC_STS", "STATIC_BASELINE"]:
        s_data = df_th[df_th["strategy"] == s_key]
        if s_data.empty:
            continue
        cpu_peak = s_data.groupby("concurrency_level")["minio_cpu_max_pct"].mean().reindex(concs)
        ax1.plot(concs, cpu_peak.values, marker=STRATEGIES[s_key]["marker"],
                 label=f"{STRATEGIES[s_key]['short_name']} (MinIO CPU)",
                 color=STRATEGIES[s_key]["color"], linewidth=2.0)

    for s_key in ["VAULT_STATIC_KV", "VAULT_DYNAMIC_STS"]:
        s_data = df_th[df_th["strategy"] == s_key]
        if s_data.empty:
            continue
        v_cpu = s_data.groupby("concurrency_level")["vault_cpu_max_pct"].mean().reindex(concs)
        ax1.plot(concs, v_cpu.values, marker="x", linestyle="--",
                 label=f"{STRATEGIES[s_key]['short_name']} (Vault CPU)",
                 color=STRATEGIES[s_key]["color"], alpha=0.7)

    ax1.set_xlabel("Poziom współbieżności ($c$)", fontweight='bold')
    ax1.set_ylabel("Szczytowe zużycie CPU kontenera [%]", fontweight='bold')
    if SHOW_CHART_TITLES:
        ax1.set_title("A: Szczytowe obciążenie procesora kontenerów (Prometheus)", fontweight='bold', pad=10)
    ax1.set_xticks(concs)
    ax1.grid(True)
    ax1.legend(loc="upper left", fontsize=8.5, frameon=True)

    # Panel B: Pamięć RAM kontenera runnera
    for s_key in ["FEDERATED_OIDC", "VAULT_STATIC_KV", "VAULT_DYNAMIC_STS", "STATIC_BASELINE"]:
        s_data = df_th[df_th["strategy"] == s_key]
        if s_data.empty:
            continue
        ram_peak = s_data.groupby("concurrency_level")["runner_ram_max_mb"].mean().reindex(concs)
        ax2.plot(concs, ram_peak.values, marker=STRATEGIES[s_key]["marker"],
                 label=f"{STRATEGIES[s_key]['short_name']} (Runner RAM)",
                 color=STRATEGIES[s_key]["color"], linewidth=2.0)

    ax2.set_xlabel("Poziom współbieżności ($c$)", fontweight='bold')
    ax2.set_ylabel("Maksymalne zużycie pamięci RAM [MB]", fontweight='bold')
    if SHOW_CHART_TITLES:
        ax2.set_title("B: Pamięć RAM kontenera runnera (Prometheus)", fontweight='bold', pad=10)
    ax2.set_xticks(concs)
    ax2.grid(True)
    ax2.legend(loc="upper left", fontsize=8.5, frameon=True)

    plt.tight_layout()
    save_multiformat_figure(fig, os.path.join(out_dir, "plot_06_server_telemetry_macro"))
    plt.close(fig)


def plot_07_network_wire_traffic(df_micro: pd.DataFrame, out_dir: str):
    """
    Rysunek 7: Efektywność protokołów - Przesłane bajty L7 oraz dekompozycja zapytań HTTP.
    """
    df = df_micro[df_micro["iteration"].isin([1, None])].copy()
    if df.empty:
        df = df_micro.copy()

    strategies = [s for s in MAIN_STRATEGIES if s in df["strategy"].unique()]
    if not strategies:
        strategies = [s for s in STRATEGIES.keys() if s in df["strategy"].unique()]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5.2))
    x = np.arange(len(strategies))

    # Panel A: Wolumen danych L7
    rx_bytes = [df[df["strategy"] == s]["bytes_received"].mean() for s in strategies]
    tx_bytes = [df[df["strategy"] == s]["bytes_sent"].mean() for s in strategies]

    ax1.bar(x - 0.18, tx_bytes, width=0.35, label="Dane wysłane (TX)", color="#3b82f6", edgecolor="black", alpha=0.9)
    ax1.bar(x + 0.18, rx_bytes, width=0.35, label="Dane odebrane (RX)", color="#10b981", edgecolor="black", alpha=0.9)

    ax1.set_ylabel("Wolumen danych L7 [Bajty]", fontweight='bold')
    if SHOW_CHART_TITLES:
        ax1.set_title("A: Ruch sieciowy warstwy aplikacji L7 (Nagłówki + Treść)", fontweight='bold', pad=10)
    ax1.set_xticks(x)
    ax1.set_xticklabels([STRATEGIES[s]["short_name"] for s in strategies], fontweight='bold')
    ax1.grid(axis='y', zorder=0)
    ax1.tick_params(axis='both', which='both', direction='out', length=5, width=1.0)
    ax1.legend(loc="upper left", frameon=True, facecolor='white', edgecolor='#e0e0e0')

    # Panel B: Liczba zapytań HTTP
    auth_reqs = [round(df[df["strategy"] == s]["auth_http_requests"].mean()) for s in strategies]
    target_reqs = [round(df[df["strategy"] == s]["target_http_requests"].mean()) for s in strategies]

    ax2.bar(x, auth_reqs, width=0.45, label="Żądania uwierzytelniające", color="#f59e0b", edgecolor="black", alpha=0.9)
    ax2.bar(x, target_reqs, width=0.45, bottom=auth_reqs, label="Żądania docelowe S3", color="#6366f1", edgecolor="black", alpha=0.9)

    ax2.set_ylabel("Liczba zapytań HTTP [całkowita]", fontweight='bold')
    if SHOW_CHART_TITLES:
        ax2.set_title("B: Liczba zapytań HTTP w procesie roboczym (Auth vs S3)", fontweight='bold', pad=10)
    ax2.set_xticks(x)
    ax2.set_xticklabels([STRATEGIES[s]["short_name"] for s in strategies], fontweight='bold')
    ax2.set_yticks([0, 1, 2, 3, 4])
    ax2.set_ylim(0, 3.8)
    ax2.grid(axis='y', zorder=0)
    ax2.tick_params(axis='both', which='both', direction='out', length=5, width=1.0)
    ax2.legend(loc="upper left", frameon=True, facecolor='white', edgecolor='#e0e0e0')

    plt.tight_layout()
    save_multiformat_figure(fig, os.path.join(out_dir, "plot_07_network_wire_traffic"))
    plt.close(fig)


def plot_08_master_combined_grid(df_micro: pd.DataFrame, df_macro: pd.DataFrame, out_dir: str):
    """
    Rysunek 8: Zestawienie zbiorcze 2x2 do podsumowania pracy i prezentacji.
    """
    fig, axs = plt.subplots(2, 2, figsize=(18, 12))
    apply_plot_style()

    # SUBPLOT A: Skalowalność
    ax_a = axs[0, 0]
    df_th = df_micro[df_micro["scenario"].isin(["baseline", "thundering_herd"])].copy()
    concs = sorted(df_th["concurrency_level"].astype(int).unique())

    for s_key in MAIN_STRATEGIES:
        if s_key not in df_th["strategy"].unique():
            continue
        meta = STRATEGIES[s_key]
        s_data = df_th[df_th["strategy"] == s_key]
        grouped = s_data.groupby("concurrency_level")["auth_time_ms"]
        means = grouped.mean().reindex(concs)
        stds = grouped.std().fillna(0.0).reindex(concs)

        ax_a.errorbar(
            concs, means.values, yerr=stds.values,
            label=meta["name"], color=meta["color"],
            fmt=f"{meta['marker']}{meta['linestyle']}",
            linewidth=2.0, markersize=5.5, markeredgecolor='white',
            capsize=3.5, elinewidth=1.2
        )

    ax_a.set_xlabel("Poziom współbieżności ($c$)")
    ax_a.set_ylabel("Czas uwierzytelniania [ms] (skala log)")
    if SHOW_CHART_TITLES:
        ax_a.set_title("A: Skalowalność uwierzytelniania pod obciążeniem", fontsize=12, fontweight='bold', pad=10)
    ax_a.set_xticks(concs)
    ax_a.get_xaxis().set_major_formatter(plt.ScalarFormatter())
    ax_a.set_yscale('log')
    ax_a.yaxis.set_major_formatter(FuncFormatter(lambda y, _: f"{y:g}"))
    ax_a.yaxis.set_minor_locator(plt.NullLocator())
    ax_a.grid(True)
    ax_a.legend(loc="upper left", frameon=True, facecolor='white', edgecolor='#e0e0e0', fontsize=9)

    # SUBPLOT B: Cykl życia
    ax_b = axs[0, 1]
    df_life = df_micro[df_micro["scenario"].isin(["credential_lifecycle", "lifecycle"])].copy()
    strategies = [s for s in MAIN_STRATEGIES if s in df_life["strategy"].unique()]
    x_b = np.arange(len(strategies))
    w_b = 0.35

    p1 = [df_life[(df_life["strategy"] == s) & (df_life["iteration"] == 1)]["auth_time_ms"].mean() for s in strategies]
    p2 = [df_life[(df_life["strategy"] == s) & (df_life["iteration"] == 2)]["auth_time_ms"].mean() for s in strategies]

    ax_b.bar(x_b - w_b/2, p1, w_b, label="Faza 1: Pobranie początkowe", color="#3b82f6", edgecolor="black", alpha=0.9)
    ax_b.bar(x_b + w_b/2, p2, w_b, label="Faza 2: Odnowienie poświadczeń", color="#10b981", edgecolor="black", alpha=0.9)
    ax_b.set_ylabel("Czas uwierzytelniania [ms]")
    if SHOW_CHART_TITLES:
        ax_b.set_title("B: Cykl życia: Pobranie vs Odnowienie", fontsize=12, fontweight='bold', pad=10)
    ax_b.set_xticks(x_b)
    ax_b.set_xticklabels([STRATEGIES[s]["short_name"] for s in strategies], fontweight='bold')
    ax_b.grid(axis='y')
    ax_b.legend(loc="upper right", frameon=True, facecolor='white', edgecolor='#e0e0e0', fontsize=9)

    # SUBPLOT C: Operacja docelowa S3
    ax_c = axs[1, 0]
    for s_key in MAIN_STRATEGIES:
        if s_key not in df_th["strategy"].unique():
            continue
        meta = STRATEGIES[s_key]
        s_data = df_th[df_th["strategy"] == s_key]
        means_s3 = s_data.groupby("concurrency_level")["target_call_time_ms"].mean().reindex(concs)
        ax_c.plot(concs, means_s3.values, marker=meta["marker"], color=meta["color"], linewidth=1.8, label=meta["name"])

    ax_c.set_xlabel("Poziom współbieżności ($c$)")
    ax_c.set_ylabel("Czas operacji S3 ListBuckets [ms]")
    if SHOW_CHART_TITLES:
        ax_c.set_title("C: Czas wykonania operacji w MinIO S3", fontsize=12, fontweight='bold', pad=10)
    ax_c.set_xticks(concs)
    ax_c.get_xaxis().set_major_formatter(plt.ScalarFormatter())
    ax_c.grid(True)
    ax_c.legend(loc="upper left", frameon=True, facecolor='white', edgecolor='#e0e0e0', fontsize=9)

    # SUBPLOT D: Czas trwania potoku makro
    ax_d = axs[1, 1]
    if not df_macro.empty:
        df_m_th = df_macro[df_macro["scenario"].isin(["baseline", "thundering_herd"])].copy()
        concs_m = sorted(df_m_th["concurrency_level"].astype(int).unique())
        for s_key in MAIN_STRATEGIES:
            if s_key not in df_m_th["strategy"].unique():
                continue
            meta = STRATEGIES[s_key]
            s_data = df_m_th[df_m_th["strategy"] == s_key]
            durations = s_data.groupby("concurrency_level")["total_pipeline_duration_s"].mean().reindex(concs_m)
            ax_d.plot(concs_m, durations.values, marker=meta["marker"], color=meta["color"], linewidth=1.8, label=meta["name"])

        ax_d.set_xlabel("Poziom współbieżności ($c$)")
        ax_d.set_ylabel("Całkowity czas potoku [s]")
        if SHOW_CHART_TITLES:
            ax_d.set_title("D: Całkowity czas potoku CI/CD (Prometheus)", fontsize=12, fontweight='bold', pad=10)
        ax_d.set_xticks(concs_m)
        ax_d.get_xaxis().set_major_formatter(plt.ScalarFormatter())
        ax_d.grid(True)
        ax_d.legend(loc="upper left", frameon=True, facecolor='white', edgecolor='#e0e0e0', fontsize=9)

    if SHOW_CHART_TITLES:
        fig.suptitle("Podsumowanie zbiorcze: Wydajność, cykl życia i skalowalność poświadczeń CI/CD",
                     fontsize=16, fontweight='bold', y=0.98)
    plt.tight_layout(rect=[0, 0, 1, 0.96] if SHOW_CHART_TITLES else [0, 0, 1, 1])

    save_multiformat_figure(fig, os.path.join(out_dir, "plot_08_master_combined_grid"))
    plt.close(fig)


def plot_09_broker_acceleration_comparison(df_micro: pd.DataFrame, out_dir: str):
    """
    Rysunek 9: Porównanie bezpośredniej federacji OIDC vs Broker PICB (ECA).
    """
    df = df_micro[df_micro["scenario"].isin(["baseline", "thundering_herd"])].copy()
    concs = sorted(df["concurrency_level"].astype(int).unique())

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.5, 5.5))

    # Panel A: Porównanie czasu uwierzytelniania
    for strat in ["FEDERATED_OIDC", "BROKER_ECA_TS", "BROKER_ON_DEMAND"]:
        if strat not in df["strategy"].unique():
            continue
        meta = STRATEGIES[strat]
        s_data = df[df["strategy"] == strat]
        grouped = s_data.groupby("concurrency_level")["auth_time_ms"]
        means = grouped.mean().reindex(concs)
        stds = grouped.std().fillna(0.0).reindex(concs)

        ax1.errorbar(
            concs, means.values, yerr=stds.values,
            label=meta["name"], color=meta["color"],
            fmt=f"{meta['marker']}{meta['linestyle']}",
            linewidth=2.4, markersize=8, markeredgecolor='white', markeredgewidth=1.2,
            capsize=4.5, elinewidth=1.4, alpha=0.95
        )

    ax1.set_xlabel("Poziom współbieżności ($c$) [liczba zadań]", fontweight='bold')
    ax1.set_ylabel("Czas wstrzymania zadania CI/CD [ms]", fontweight='bold')
    if SHOW_CHART_TITLES:
        ax1.set_title("A: Czas oczekiwania na poświadczenie (Direct OIDC vs Broker)", fontweight='bold', pad=10)
    ax1.set_xticks(concs)
    ax1.grid(True)
    ax1.legend(loc="upper left", frameon=True, facecolor='white', edgecolor='#e0e0e0')

    # Panel B: Współczynnik przyspieszenia (Speedup Factor)
    oidc_means = df[df["strategy"] == "FEDERATED_OIDC"].groupby("concurrency_level")["auth_time_ms"].mean()
    broker_means = df[df["strategy"] == "BROKER_ECA_TS"].groupby("concurrency_level")["auth_time_ms"].mean()

    speedups = []
    valid_concs = []
    for c in concs:
        if c in oidc_means.index and c in broker_means.index and broker_means[c] > 0:
            speedups.append(oidc_means[c] / broker_means[c])
            valid_concs.append(c)

    if speedups:
        bars = ax2.bar([str(c) for c in valid_concs], speedups, color="#059669", edgecolor="#064e3b", width=0.45, alpha=0.9)
        for bar in bars:
            h = bar.get_height()
            ax2.text(bar.get_x() + bar.get_width()/2., h + max(speedups)*0.02,
                     f"{h:.1f}x", ha='center', va='bottom', fontweight='bold', fontsize=10, color="#064e3b")
        ax2.set_xlabel("Poziom współbieżności ($c$)", fontweight='bold')
        ax2.set_ylabel("Współczynnik przyspieszenia ($T_{OIDC} / T_{Broker}$)", fontweight='bold')
        if SHOW_CHART_TITLES:
            ax2.set_title("B: Przyspieszenie uzyskane dzięki asynchronicznemu ECA", fontweight='bold', pad=10)
        ax2.grid(True, axis='y')

    plt.tight_layout()
    save_multiformat_figure(fig, os.path.join(out_dir, "plot_09_broker_acceleration_comparison"))
    plt.close(fig)


def plot_10_ablation_matrix_breakdown(df: pd.DataFrame, out_dir: str):
    """
    Rysunek 10: Analiza ablacyjna komponentów Brokera (ECA vs Traffic Shaping).
    Porównuje 4 warianty Brokera oraz Direct OIDC pod kątem:
      - Czasu wstrzymania runnera (T_wait)
      - Rzeczywistego czasu wymiany STS w tle (T_acq)
    """
    sub_df = df[df["scenario"] == "thundering_herd"]
    if sub_df.empty:
        sub_df = df

    available_concs = sorted(sub_df["concurrency_level"].astype(int).unique())
    target_c = available_concs[-1] if available_concs else 20
    sub_c = sub_df[sub_df["concurrency_level"].astype(int) == target_c]

    fig, ax = plt.subplots(figsize=(10.5, 5.8))
    
    ablation_strats = [
        ("FEDERATED_OIDC", "Direct OIDC\n(Bez brokera)", "#2563eb"),
        ("BROKER_ON_DEMAND", "Broker PICB\nOn-Demand (Bez TS)", "#06b6d4"),
        ("BROKER_ON_DEMAND_TS", "Broker PICB\nOn-Demand + TS", "#0d9488"),
        ("BROKER_ECA", "Broker PICB\nECA (Bez TS)", "#10b981"),
        ("BROKER_ECA_TS", "Broker PICB\nECA + TS (Pełny)", "#059669"),
    ]

    labels = []
    t_waits = []
    t_acqs = []
    colors = []

    for strat_key, display_label, col in ablation_strats:
        sdata = sub_c[sub_c["strategy"] == strat_key]
        if not sdata.empty:
            labels.append(display_label)
            colors.append(col)
            wait_val = sdata["t_wait_ms"].mean() if "t_wait_ms" in sdata.columns and sdata["t_wait_ms"].notna().any() else sdata["auth_time_ms"].mean()
            if "t_acquisition_ms" in sdata.columns and sdata["t_acquisition_ms"].notna().any():
                acq_val = sdata["t_acquisition_ms"].mean()
            elif "secret_gen_ms" in sdata.columns and sdata["secret_gen_ms"].notna().any():
                acq_val = sdata["secret_gen_ms"].mean()
            else:
                acq_val = wait_val
            t_waits.append(wait_val)
            t_acqs.append(acq_val if acq_val > 0 else wait_val)

    if not labels:
        plt.close(fig)
        return

    x = np.arange(len(labels))
    width = 0.35

    rects1 = ax.bar(x - width/2, t_waits, width, label='Czas wstrzymania runnera $T_{wait}$ [ms]', color=colors, alpha=0.9, edgecolor='#1f2937')
    rects2 = ax.bar(x + width/2, t_acqs, width, label='Czas zapytania STS w tle $T_{acq}$ [ms]', color='#9ca3af', alpha=0.7, hatch='//', edgecolor='#4b5563')

    ax.set_ylabel('Czas operacji [ms] (skala logarytmiczna)', fontweight='bold')
    if SHOW_CHART_TITLES:
        ax.set_title(f'Analiza ablacyjna mechanizmów Brokera PICB ($c={target_c}$)', fontweight='bold', pad=12)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontweight='bold', fontsize=9.5)
    ax.set_yscale('log')
    ax.yaxis.set_major_formatter(FuncFormatter(lambda y, _: f"{y:g}"))
    ax.legend(loc='upper right', frameon=True)
    ax.grid(True, axis='y', linestyle='--', alpha=0.4)

    # Wartości liczbowe na słupkach
    for bar in rects1:
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2., h * 1.15, f"{h:.1f}", ha='center', va='bottom', fontsize=8.5, fontweight='bold')

    plt.tight_layout()
    save_multiformat_figure(fig, os.path.join(out_dir, "plot_10_ablation_matrix_breakdown"))
    plt.close(fig)


def plot_11_setup_delay_sensitivity(df: pd.DataFrame, out_dir: str):
    """
    Rysunek 11: Krzywa wrażliwości na czas fazy setupu runnera.
    Pokazuje, jak wydłużenie przygotowania zadania całkowicie maskuje czas pozyskania poświadczeń.
    """
    if "setup_delay_s" not in df.columns:
        return

    delays = sorted(df["setup_delay_s"].dropna().unique())
    if len(delays) < 2:
        return

    fig, ax = plt.subplots(figsize=(8.5, 5))
    for strat in ["FEDERATED_OIDC", "BROKER_ECA_TS", "BROKER_ECA"]:
        sub = df[df["strategy"] == strat]
        if sub.empty:
            continue
        cfg = STRATEGIES.get(strat, {"color": "#333333", "marker": "o", "short_name": strat})
        means = sub.groupby("setup_delay_s")["auth_time_ms"].mean()
        ax.plot(means.index, means.values, marker=cfg["marker"], color=cfg["color"], label=cfg["short_name"], linewidth=2, markersize=8)

    ax.set_xlabel('Czas trwania fazy przygotowawczej zadania (sekundy)', fontweight='bold')
    ax.set_ylabel('Odczuwalny czas oczekiwania $T_{wait}$ [ms] (skala log)', fontweight='bold')
    if SHOW_CHART_TITLES:
        ax.set_title('Wpływ czasu fazy przygotowawczej zadania na maskowanie latencji (ECA)', fontweight='bold', pad=12)
    ax.set_yscale('log')
    ax.yaxis.set_major_formatter(FuncFormatter(lambda y, _: f"{y:g}"))
    ax.legend(frameon=True)
    ax.grid(True, linestyle='--', alpha=0.4)

    plt.tight_layout()
    save_multiformat_figure(fig, os.path.join(out_dir, "plot_11_setup_delay_sensitivity"))
    plt.close(fig)


# ===========================================================================
# 3. GŁÓWNA PĘTLA WYKONAWCZA
# ===========================================================================
def main():
    parser = argparse.ArgumentParser(description="Pakiet do generowania publikacyjnych wykresów naukowych")
    parser.add_argument("--results-dir", default=os.path.abspath("./results"), help="Katalog wyników zawierający podkatalog master/")
    parser.add_argument("--output-dir", default=None, help="Katalog wyjściowy na wygenerowane wykresy")
    parser.add_argument("--no-titles", action="store_true", help="Ukryj tytuły wykresów (przydatne do składu w LaTeX-u)")
    args = parser.parse_args()

    global SHOW_CHART_TITLES
    if args.no_titles:
        SHOW_CHART_TITLES = False

    apply_plot_style()

    micro_path = os.path.join(args.results_dir, "master", "master_micro_metrics.csv")
    macro_path = os.path.join(args.results_dir, "master", "master_macro_metrics.csv")

    if not os.path.isfile(micro_path):
        print(f"[!] Błąd: Plik {micro_path} nie istnieje. Uruchom najpierw merge_results.py!", file=sys.stderr)
        sys.exit(1)

    out_dir = args.output_dir or os.path.join(args.results_dir, "plots")
    os.makedirs(out_dir, exist_ok=True)

    df_micro = pd.read_csv(micro_path)
    df_macro = pd.read_csv(macro_path) if os.path.isfile(macro_path) else pd.DataFrame()

    print("=" * 80)
    print(f"[*] PAKIET WIZUALIZACJI WYNIKÓW EMPIRYCZNYCH (Grafika wektorowa do publikacji)")
    print(f"    Mikro-telemetria: {len(df_micro)} rekordów z {micro_path}")
    print(f"    Makro-telemetria: {len(df_macro)} rekordów z {macro_path}")
    print(f"    Formaty wyjścia:  .svg (Wektorowy), .pdf (Wektorowy LaTeX), .png (300 DPI Raster)")
    print(f"    Katalog docelowy: {out_dir}")
    print(f"    Tryb tytułów:     {'WŁĄCZONE (Prezentacja)' if SHOW_CHART_TITLES else 'WYŁĄCZONE (LaTeX / praca dyplomowa)'}")
    print("=" * 80)

    plot_01_credential_lifecycle(df_micro, out_dir)
    plot_02_concurrency_scalability(df_micro, out_dir)
    plot_03_tail_latency_percentiles(df_micro, out_dir)
    plot_04_target_s3_latency(df_micro, out_dir)
    plot_05_client_resource_footprint(df_micro, out_dir)
    plot_06_server_telemetry_macro(df_macro, out_dir)
    plot_07_network_wire_traffic(df_micro, out_dir)
    plot_08_master_combined_grid(df_micro, df_macro, out_dir)
    plot_09_broker_acceleration_comparison(df_micro, out_dir)
    plot_10_ablation_matrix_breakdown(df_micro, out_dir)
    plot_11_setup_delay_sensitivity(df_micro, out_dir)

    print("=" * 80)
    print(f"[✓] Pomyślnie wygenerowano komplet publikacyjnych figur naukowych!")
    print(f"    Gotowe do wklejenia do prezentacji i pracy dyplomowej ({out_dir}/*.pdf, *.png)")
    print("=" * 80)


if __name__ == "__main__":
    main()
