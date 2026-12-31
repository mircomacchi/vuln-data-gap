"""Draw images/wait_by_month.png from results/never_kev_by_month.csv.

Run from the project root: uv run python images/make_images.py
"""

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import pandas as pd

NAVY, GREY = "#1F4E79", "#6b6b6b"
plt.rcParams.update(
    {
        "font.family": ["Arial", "Helvetica", "DejaVu Sans"],
        "font.size": 10.5,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.linewidth": 0.8,
    }
)


def main():
    d = pd.read_csv("results/never_kev_by_month.csv").dropna(subset=["without_day30"])
    share = d["without_day30"] * 100
    x = range(len(d))
    fig, ax = plt.subplots(figsize=(8.8, 4.3))
    fig.subplots_adjust(left=0.08, right=0.97, top=0.86, bottom=0.14)
    fig.text(
        0.012,
        0.935,
        "Product lists arrive later",
        size=13,
        weight="bold",
    )
    ax.fill_between(x, d["day30_lo"] * 100, d["day30_hi"] * 100, color=NAVY, alpha=0.13, lw=0)
    ax.plot(x, share, color=NAVY, lw=2, marker="o", ms=5)
    # Months are drawn at their middle, so 15 April falls on the April point.
    ax.axvline(3, color="black", lw=1, ls=(0, (4, 3)))
    ax.text(3.1, 95, "15 April: the NVD starts\nto set priorities", va="center")
    # January is labelled too: the wait was already long before the new rules.
    for month, offset in [(0, (0, 11)), (3, (17, -14)), (len(d) - 1, (0, 11))]:
        ax.annotate(
            f"{share.iloc[month]:.0f}%",
            (month, share.iloc[month]),
            xytext=offset,
            textcoords="offset points",
            ha="center",
            color=NAVY,
            weight="bold",
        )
    ax.text(5.1, 24, "shaded: 95% interval", color=GREY)
    ax.set(
        ylim=(0, 100),
        xlabel="Month of publication, 2026",
        ylabel="Still without the list after 30 days (%)",
    )
    ax.set_xticks(list(x), pd.to_datetime(d["month"]).dt.strftime("%b"))
    fig.savefig("images/wait_by_month.png", dpi=200)


if __name__ == "__main__":
    main()
