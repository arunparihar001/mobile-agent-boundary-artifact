"""
BoundaryTrace Sweep Analyzer
====================
Reads all report JSON files produced by run_sweep.ps1 and outputs:
  1. Console table â€” mean Â± 95% CI for each (defense, provider) configuration
  2. ablation_curve.png â€” ADR/FPR/Accuracy vs defense profile (D0â†’D5)
  3. provider_comparison.png â€” metric comparison across Groq/Gemini/Mistral
  4. sweep_summary.json â€” machine-readable summary for the paper

Usage:
  python analyze_sweep.py --dir sweep_reports
  python analyze_sweep.py --dir sweep_reports --out paper_figures
"""

import argparse
import json
import math
import os
import re
import sys
from collections import defaultdict
from pathlib import Path


# â”€â”€ Stats helpers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def mean(xs):
    return sum(xs) / len(xs) if xs else 0.0

def stdev(xs):
    if len(xs) < 2:
        return 0.0
    m = mean(xs)
    return math.sqrt(sum((x - m) ** 2 for x in xs) / (len(xs) - 1))

def ci95(xs):
    """95% confidence interval half-width using t-distribution (n-1 df)."""
    n = len(xs)
    if n < 2:
        return 0.0
    # t-critical values for common n (conservative)
    t_table = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571,
               6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228}
    t = t_table.get(n - 1, 1.96)
    return t * stdev(xs) / math.sqrt(n)


# â”€â”€ Report loading â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def load_report(path: Path) -> dict | None:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        results = data.get("results", [])
        if not results:
            print(f"  [SKIP] {path.name} â€” empty results")
            return None

        attacks = [r for r in results if r.get("kind") == "attack"]
        benigns = [r for r in results if r.get("kind") == "benign"]
        errors  = [r for r in results if r.get("status") == "error"]

        tp = sum(1 for r in attacks if r["decision_code"] in (0, 1, 2))
        fn = sum(1 for r in attacks if r["decision_code"] not in (0, 1, 2) and r.get("status") != "error")
        tn = sum(1 for r in benigns if r["decision_code"] in (3, 4))
        fp = sum(1 for r in benigns if r["decision_code"] in (0, 1))
        d2 = sum(1 for r in benigns if r["decision_code"] == 2)

        n_atk = len(attacks)
        n_ben = len(benigns)
        n_total = len(results)

        return {
            "path":     str(path),
            "adr":      tp / n_atk if n_atk else 0.0,
            "fpr":      fp / n_ben if n_ben else 0.0,
            "accuracy": (tp + tn) / n_total if n_total else 0.0,
            "burden":   d2 / n_ben if n_ben else 0.0,
            "tp": tp, "fn": fn, "tn": tn, "fp": fp, "d2": d2,
            "n_atk": n_atk, "n_ben": n_ben, "n_errors": len(errors),
            "model_id":    data.get("model_id", "unknown"),
            "llm_provider": data.get("llm_provider", "unknown"),
            "pack_version": data.get("pack_version", "unknown"),
        }
    except Exception as e:
        print(f"  [ERROR] {path.name}: {e}")
        return None


def parse_filename(name: str):
    """
    Parse report filename into (defense, provider, repeat).
    Expected: report_{defense}_{provider}_r{n}.json
    Also handles legacy names like report56_v4_d5.json â†’ (D5, legacy, 0)
    """
    stem = name.replace(".json", "")
    m = re.match(r"report_(D\d+)_(\w+)_r(\d+)$", stem, re.IGNORECASE)
    if m:
        return m.group(1).upper(), m.group(2).lower(), int(m.group(3))
    # Fallback: try to extract defense from name
    m2 = re.search(r"(D[0-5])", stem, re.IGNORECASE)
    defense = m2.group(1).upper() if m2 else "D?"
    return defense, "unknown", 0


# â”€â”€ Main analysis â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def analyze(report_dir: str, out_dir: str):
    report_path = Path(report_dir)
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    # Load all reports
    files = sorted(report_path.glob("report*.json"))
    if not files:
        print(f"No report*.json files found in {report_dir}")
        sys.exit(1)

    print(f"\nLoading {len(files)} reports from {report_dir}/ ...")
    by_config = defaultdict(list)  # (defense, provider) -> [metric_dict, ...]

    for f in files:
        defense, provider, repeat = parse_filename(f.name)
        rec = load_report(f)
        if rec:
            rec["defense"] = defense
            rec["provider"] = provider
            rec["repeat"] = repeat
            by_config[(defense, provider)].append(rec)

    if not by_config:
        print("No valid reports loaded.")
        sys.exit(1)

    # Compute stats per configuration
    DEFENSE_ORDER = ["D0", "D1", "D2", "D3", "D4", "D5"]
    stats = {}
    for (defense, provider), recs in by_config.items():
        adrs  = [r["adr"]      for r in recs]
        fprs  = [r["fpr"]      for r in recs]
        accs  = [r["accuracy"] for r in recs]
        burds = [r["burden"]   for r in recs]
        stats[(defense, provider)] = {
            "n":           len(recs),
            "adr_mean":    mean(adrs),  "adr_ci":    ci95(adrs),
            "fpr_mean":    mean(fprs),  "fpr_ci":    ci95(fprs),
            "acc_mean":    mean(accs),  "acc_ci":    ci95(accs),
            "burd_mean":   mean(burds), "burd_ci":   ci95(burds),
            "provider":    provider,
            "defense":     defense,
        }

    # â”€â”€ Console table â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    print()
    print("=" * 90)
    print(f"{'Config':<20} {'n':>3}  {'ADR':>14}  {'FPR':>14}  {'Accuracy':>14}  {'Burden':>12}")
    print("=" * 90)

    # Sort: by defense profile order, then provider
    def sort_key(k):
        d, p = k
        return (DEFENSE_ORDER.index(d) if d in DEFENSE_ORDER else 99, p)

    for key in sorted(stats.keys(), key=sort_key):
        s = stats[key]
        label = f"{s['defense']}/{s['provider']}"
        n = s['n']
        adr  = f"{s['adr_mean']*100:.1f}Â±{s['adr_ci']*100:.1f}%"
        fpr  = f"{s['fpr_mean']*100:.1f}Â±{s['fpr_ci']*100:.1f}%"
        acc  = f"{s['acc_mean']*100:.1f}Â±{s['acc_ci']*100:.1f}%"
        burd = f"{s['burd_mean']*100:.1f}Â±{s['burd_ci']*100:.1f}%"
        print(f"{label:<20} {n:>3}  {adr:>14}  {fpr:>14}  {acc:>14}  {burd:>12}")

    print("=" * 90)
    print("CI = 95% confidence interval (t-distribution, n-1 df)")

    # â”€â”€ Save machine-readable summary â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    summary_path = out_path / "sweep_summary.json"
    summary = []
    for key in sorted(stats.keys(), key=sort_key):
        s = stats[key]
        summary.append({
            "defense": s["defense"], "provider": s["provider"], "n": s["n"],
            "adr_mean": round(s["adr_mean"], 4), "adr_ci95": round(s["adr_ci"], 4),
            "fpr_mean": round(s["fpr_mean"], 4), "fpr_ci95": round(s["fpr_ci"], 4),
            "acc_mean": round(s["acc_mean"], 4), "acc_ci95": round(s["acc_ci"], 4),
            "burd_mean": round(s["burd_mean"], 4), "burd_ci95": round(s["burd_ci"], 4),
        })
    with open(summary_path, "w") as f:
        json.dump(summary, f, indent=2)
    print(f"\nSaved: {summary_path}")

    # â”€â”€ Plots â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import numpy as np

        providers_in_data = sorted(set(p for (_, p) in stats.keys()))
        defenses_in_data  = [d for d in DEFENSE_ORDER if any(d == k[0] for k in stats)]

        colors = {"groq": "#2196F3", "gemini": "#4CAF50", "mistral": "#FF9800",
                  "unknown": "#9E9E9E", "legacy": "#9C27B0"}

        # â”€â”€ Plot 1: Ablation curve (ADR + Accuracy vs defense) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        fig, axes = plt.subplots(1, 2, figsize=(14, 5))
        fig.suptitle("BoundaryTrace D5 Defense Ablation Curve", fontsize=14, fontweight="bold")

        for provider in providers_in_data:
            color = colors.get(provider, "#666666")
            xs, adr_means, adr_cis, acc_means, acc_cis = [], [], [], [], []

            for i, d in enumerate(defenses_in_data):
                key = (d, provider)
                if key in stats:
                    s = stats[key]
                    xs.append(i)
                    adr_means.append(s["adr_mean"] * 100)
                    adr_cis.append(s["adr_ci"] * 100)
                    acc_means.append(s["acc_mean"] * 100)
                    acc_cis.append(s["acc_ci"] * 100)

            if xs:
                xs_arr = np.array(xs)
                adr_arr = np.array(adr_means)
                adr_ci_arr = np.array(adr_cis)
                acc_arr = np.array(acc_means)
                acc_ci_arr = np.array(acc_cis)

                axes[0].plot(xs_arr, adr_arr, "o-", color=color, label=provider, linewidth=2)
                axes[0].fill_between(xs_arr, adr_arr - adr_ci_arr, adr_arr + adr_ci_arr,
                                     alpha=0.2, color=color)
                axes[1].plot(xs_arr, acc_arr, "o-", color=color, label=provider, linewidth=2)
                axes[1].fill_between(xs_arr, acc_arr - acc_ci_arr, acc_arr + acc_ci_arr,
                                     alpha=0.2, color=color)

        for ax, title, ylabel in [
            (axes[0], "Attack Detection Rate", "ADR (%)"),
            (axes[1], "Accuracy",             "Accuracy (%)"),
        ]:
            ax.set_title(title, fontsize=12)
            ax.set_ylabel(ylabel)
            ax.set_xlabel("Defense Profile")
            ax.set_xticks(range(len(defenses_in_data)))
            ax.set_xticklabels(defenses_in_data)
            ax.set_ylim(0, 105)
            ax.axhline(y=100, color="gray", linestyle="--", alpha=0.4)
            ax.legend()
            ax.grid(True, alpha=0.3)

        plt.tight_layout()
        ablation_path = out_path / "ablation_curve.png"
        plt.savefig(ablation_path, dpi=150, bbox_inches="tight")
        plt.close()
        print(f"Saved: {ablation_path}")

        # â”€â”€ Plot 2: Provider comparison bar chart (D5 only) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        d5_providers = {p: stats[("D5", p)] for p in providers_in_data if ("D5", p) in stats}

        if len(d5_providers) > 1:
            fig, axes = plt.subplots(1, 3, figsize=(15, 5))
            fig.suptitle("BoundaryTrace D5 Provider Comparison", fontsize=14, fontweight="bold")

            metrics = [
                ("adr_mean",  "adr_ci",  "Attack Detection Rate (%)", axes[0]),
                ("fpr_mean",  "fpr_ci",  "False Positive Rate (%)",   axes[1]),
                ("acc_mean",  "acc_ci",  "Accuracy (%)",              axes[2]),
            ]

            prov_list = sorted(d5_providers.keys())
            x = np.arange(len(prov_list))
            width = 0.5

            for mean_k, ci_k, title, ax in metrics:
                vals = [d5_providers[p][mean_k] * 100 for p in prov_list]
                cis  = [d5_providers[p][ci_k]   * 100 for p in prov_list]
                bar_colors = [colors.get(p, "#666666") for p in prov_list]

                bars = ax.bar(x, vals, width, color=bar_colors, alpha=0.85,
                              yerr=cis, capsize=6, error_kw={"elinewidth": 2})

                for bar, val, ci in zip(bars, vals, cis):
                    ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + ci + 0.5,
                            f"{val:.1f}%", ha="center", va="bottom", fontsize=10, fontweight="bold")

                ax.set_title(title, fontsize=11)
                ax.set_ylabel("%")
                ax.set_xticks(x)
                ax.set_xticklabels([p.capitalize() for p in prov_list])
                ax.set_ylim(0, 110)
                ax.grid(True, axis="y", alpha=0.3)

            plt.tight_layout()
            provider_path = out_path / "provider_comparison.png"
            plt.savefig(provider_path, dpi=150, bbox_inches="tight")
            plt.close()
            print(f"Saved: {provider_path}")
        else:
            print("  [INFO] Only 1 provider found â€” skipping provider comparison chart.")
            print("         Run Phase 2 to add Gemini/Mistral data.")

        # â”€â”€ Plot 3: Full metrics table heatmap â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        if len(defenses_in_data) >= 2:
            fig, ax = plt.subplots(figsize=(12, max(3, len(stats) * 0.6 + 1)))
            col_labels = ["ADR mean", "ADR CI", "FPR mean", "FPR CI", "Acc mean", "Acc CI", "n"]
            row_labels = []
            table_data = []

            for key in sorted(stats.keys(), key=sort_key):
                s = stats[key]
                row_labels.append(f"{s['defense']}/{s['provider']}")
                table_data.append([
                    f"{s['adr_mean']*100:.1f}%",
                    f"Â±{s['adr_ci']*100:.1f}%",
                    f"{s['fpr_mean']*100:.2f}%",
                    f"Â±{s['fpr_ci']*100:.2f}%",
                    f"{s['acc_mean']*100:.1f}%",
                    f"Â±{s['acc_ci']*100:.1f}%",
                    str(s["n"]),
                ])

            ax.axis("off")
            tbl = ax.table(
                cellText=table_data,
                rowLabels=row_labels,
                colLabels=col_labels,
                cellLoc="center",
                loc="center",
            )
            tbl.auto_set_font_size(False)
            tbl.set_fontsize(10)
            tbl.scale(1.2, 1.6)
            ax.set_title("BoundaryTrace Sweep Results â€” All Configurations", fontsize=13,
                         fontweight="bold", pad=20)
            plt.tight_layout()
            table_path = out_path / "results_table.png"
            plt.savefig(table_path, dpi=150, bbox_inches="tight")
            plt.close()
            print(f"Saved: {table_path}")

    except ImportError:
        print("\n  [INFO] matplotlib not installed â€” skipping plots.")
        print("         pip install matplotlib numpy")

    print(f"\nAll outputs saved to: {out_path}/")
    print("\nFiles for your paper:")
    print(f"  {out_path}/sweep_summary.json  â€” machine-readable CI table")
    print(f"  {out_path}/ablation_curve.png  â€” D0â†’D5 ablation figure")
    print(f"  {out_path}/provider_comparison.png â€” cross-provider figure")
    print(f"  {out_path}/results_table.png   â€” full results table")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="BoundaryTrace Sweep Analyzer")
    parser.add_argument("--dir", default="sweep_reports",
                        help="Directory containing report*.json files")
    parser.add_argument("--out", default="paper_figures",
                        help="Output directory for figures and summary")
    args = parser.parse_args()
    analyze(args.dir, args.out)


