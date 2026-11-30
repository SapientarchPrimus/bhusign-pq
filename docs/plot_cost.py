import csv
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

HERE = Path(__file__).resolve().parent
INK, SOFT, GRID, MARK, FAULT = "#1F2A44", "#55607A", "#E3E6EB", "#1F2A44", "#B3261E"

runs = defaultdict(list)
cap = {}
for r in csv.DictReader((HERE / "forgery_cost.csv").open()):
    k = int(r["reuses"])
    runs[k].append((int(r["trials"]), r["found"] == "1"))
    cap[k] = int(r["cap"])

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 13, "axes.edgecolor": SOFT,
                     "axes.labelcolor": INK, "xtick.color": SOFT, "ytick.color": SOFT})
fig, ax = plt.subplots(figsize=(12, 6.6), dpi=150)
fig.subplots_adjust(left=0.07, right=0.97, top=0.78, bottom=0.13)

for k in sorted(runs):
    vals = np.array([t for t, _ in runs[k]], dtype=float)
    found = sum(ok for _, ok in runs[k])
    if found == 0:
        ax.annotate("", xy=(k, cap[k] * 3.2), xytext=(k, cap[k]),
                    arrowprops=dict(arrowstyle="-|>", color=FAULT, lw=2))
        ax.plot(k, cap[k], "o", ms=10, mfc="white", mec=FAULT, mew=2, zorder=3)
        ax.annotate(f"no forgery in\n{cap[k] // 1_000_000} million tries\n(all {len(vals)} runs)",
                    (k, cap[k]), xytext=(-14, 0), textcoords="offset points", color=INK, fontsize=11.5,
                    ha="right", va="center")
        continue
    lo, med, hi = np.percentile(vals, [10, 50, 90])
    ax.plot([k, k], [max(lo, 1), hi], color=MARK, lw=2, solid_capstyle="round", alpha=0.45)
    ax.plot(k, med, "o", ms=9, color=MARK, mec="white", mew=2, zorder=3)
    if found < len(vals):
        ax.annotate("", xy=(k, cap[k] * 3.2), xytext=(k, hi),
                    arrowprops=dict(arrowstyle="-|>", color=FAULT, lw=1.6, linestyle=(0, (2, 2))))
        ax.annotate(f"{len(vals) - found} of {len(vals)} runs: no forgery\nwithin {cap[k] // 1_000_000} million tries",
                    (k, hi), xytext=(12, 4), textcoords="offset points", color=INK, fontsize=11.5)
    label = f"{med / 1e6:.1f} million" if med >= 1e6 else (f"{med:,.0f}" if med >= 10 else f"{med:g}")
    ax.annotate(label, (k, med), xytext=(-12, 0), textcoords="offset points", ha="right", va="center",
                color=INK, fontsize=12, fontweight="bold")

ax.annotate("live demo uses 8 reuses", (8, 67), xytext=(8.6, 2500), color=SOFT, fontsize=11.5,
            arrowprops=dict(arrowstyle="-", color=SOFT, lw=1))

ax.set_yscale("log")
ax.set_ylim(0.6, 3e8)
ax.set_xlim(-0.6, 17)
ax.set_xticks(sorted(runs))
ax.spines["bottom"].set_bounds(1.5, 17)
ax.set_xlabel("Signatures made with the same one-time key (reuses after rollback)")
ax.set_ylabel("Random tries needed to forge")
ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(
    lambda v, _: {1: "1", 10: "10", 100: "100", 1e3: "1k", 1e4: "10k", 1e5: "100k",
                  1e6: "1M", 1e7: "10M", 1e8: "100M"}.get(v, "")))
ax.grid(axis="y", color=GRID, lw=1)
ax.set_axisbelow(True)
for s in ("top", "right"):
    ax.spines[s].set_visible(False)

fig.text(0.07, 0.92, "Every extra reuse of a one-time key makes forging a land record far cheaper",
         fontsize=17, fontweight="bold", color=INK)
fig.text(0.07, 0.835, "BhuSign-PQ (LMS, W = 8, 34 hash chains). Dot: median tries. Bar: middle 80% of runs.\n"
         "40 runs per point, except 2 reuses (5 runs) and 3 reuses (12 runs).", fontsize=12, color=SOFT)

fig.savefig(HERE / "forgery_cost.png", facecolor="white")
print("ok")
