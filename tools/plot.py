#!/usr/bin/env python3
import glob, json, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

LABELS = ["<10us", "<100us", "<1ms", "<10ms", ">=10ms"]

def load(path):
    rows = []
    with open(path) as f:
        for line in f:
            if line.startswith("{"):
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return rows

runs = {}
for p in sorted(glob.glob("analysis/results/*.json")):
    rows = load(p)
    if rows:
        runs[os.path.basename(p)[:-5]] = rows

os.makedirs("analysis/plots", exist_ok=True)

# 1) Syscall-uri pe secundă în timp
fig, ax = plt.subplots(figsize=(10, 5))
for name, rows in runs.items():
    ax.plot(range(len(rows)), [r["syscall_count"] for r in rows], label=name)
ax.set_xlabel("secunda")
ax.set_ylabel("syscall-uri / secundă")
ax.set_yscale("log")
ax.set_title("Syscall-uri în timp")
ax.legend(fontsize=6)
fig.tight_layout()
fig.savefig("analysis/plots/syscalls_over_time.png", dpi=130)

# 2) Histograma duratelor, per workload
for w in ["market-data", "cpu-intensive", "io-intensive"]:
    sel = {n: r for n, r in runs.items() if n.startswith(w + "-")}
    if not sel:
        continue
    fig, ax = plt.subplots(figsize=(11, 5))
    width = 0.8 / len(sel)
    for k, (name, rows) in enumerate(sel.items()):
        hist = [sum(r["syscall_duration_histogram"][i] for r in rows) for i in range(5)]
        total = sum(hist) or 1
        pct = [100 * h / total for h in hist]
        ax.bar([i + k * width for i in range(5)], pct, width,
               label=f"{name.replace(w + '-', '')} ({sum(hist)} apeluri)")
    ax.set_xticks([i + 0.4 - width / 2 for i in range(5)])
    ax.set_xticklabels(LABELS)
    ax.set_ylabel("% din syscall-uri")
    ax.set_title(f"Histograma duratelor: {w}")
    ax.legend(fontsize=7)
    fig.tight_layout()
    fig.savefig(f"analysis/plots/hist_{w}.png", dpi=130)

# 3) Total syscall-uri pe rulare
fig, ax = plt.subplots(figsize=(10, 6))
names = list(runs)
totals = [sum(r["syscall_count"] for r in runs[n]) for n in names]
ax.barh(names, totals)
ax.set_xscale("log")
ax.set_xlabel("total syscall-uri")
ax.set_title("Total syscall-uri per rulare")
fig.tight_layout()
fig.savefig("analysis/plots/totals.png", dpi=130)

print("Gata:", ", ".join(sorted(os.listdir("analysis/plots"))))
