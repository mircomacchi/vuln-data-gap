"""Kaplan-Meier curves for the time until a field first appears.

Input: a table with columns cve, group, field, days, observed (one row per CVE and field).
In the full analysis this table comes from Mirco's SQL (table `times`);
reference.times() builds the same table in Python for the tests.
"""

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import pandas as pd
from lifelines import KaplanMeierFitter

GROUP_LABELS = {
    "kev_after": "In KEV, published after 15 Apr",
    "never_kev_post": "Not in KEV, published after 15 Apr",
    "never_kev_pre": "Not in KEV, published before 15 Apr",
}
FIELD_LABELS = {"severity": "a severity score", "products": "an NVD CPE configuration"}
CHECKPOINTS = [0, 1, 7, 30, 90]


def share_without(times: pd.DataFrame, field: str, group: str) -> pd.DataFrame:
    """Share of CVEs still without the field at each checkpoint, with 95% intervals."""
    sub = times[(times["field"] == field) & (times["group"] == group)]
    kmf = KaplanMeierFitter().fit(sub["days"], sub["observed"])
    ci = kmf.confidence_interval_survival_function_
    rows = []
    for day in CHECKPOINTS:
        s = float(kmf.survival_function_at_times(day).iloc[0])
        lo = float(ci[ci.index <= day].iloc[-1, 0]) if (ci.index <= day).any() else 1.0
        hi = float(ci[ci.index <= day].iloc[-1, 1]) if (ci.index <= day).any() else 1.0
        rows.append({"group": group, "field": field, "day": day, "without": s, "lo": lo, "hi": hi})
    return pd.DataFrame(rows)


def figure(times: pd.DataFrame, path: str, horizon: float = 180) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(10, 4), sharey=True)
    colours = {"kev_after": "#b2182b", "never_kev_post": "#4d4d4d", "never_kev_pre": "#9e9e9e"}
    for ax, field in zip(axes, ["severity", "products"], strict=True):
        for group, label in GROUP_LABELS.items():
            sub = times[(times["field"] == field) & (times["group"] == group)]
            if sub.empty:
                continue
            kmf = KaplanMeierFitter(label=f"{label} (n={len(sub)})")
            kmf.fit(sub["days"], sub["observed"])
            kmf.plot_survival_function(ax=ax, color=colours[group], linewidth=2, ci_alpha=0.15)
        ax.set_xlim(0, horizon)
        ax.set_ylim(0, 1)
        ax.set_xlabel("Days since publication in the NVD")
        ax.set_title(f"Still without {FIELD_LABELS[field]}")
        ax.grid(alpha=0.3)
        ax.spines[["top", "right"]].set_visible(False)
    axes[0].set_ylabel("Share of CVEs")
    axes[1].get_legend().remove()
    axes[0].legend(frameon=False, fontsize=8, loc="center right")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
