#!/usr/bin/env python3
"""Turns results/router/ into one table and three figures for the paper.

    python make_router_results.py

Reads   results/router/router_runs.csv (run_router_lab.py)
Writes  results/router/router_table.csv, and in results/figures/ (.png and .pdf)
        fig_router_leak (DNS, ping, cookie) and fig_router_web (other parts of a web request)
        fig_router_dns (other parts of a DNS question)

The figures have no 4 KB line on purpose: the limit counts hidden text in the traffic (base32 names,
base64 cookies), which is longer than the file bytes shown here.
"""
import re
import statistics
from collections import OrderedDict

from make_results import AQUA, BLUE, CHANNEL_LABEL, INK_2, ORANGE, read, save, style, write

USUAL = ("name", "ping", "cookie")      # the hiding places of exfil.py
WORDS = {"bytes": "not text", "behind": "behind the name"}
COLOR = {"dns": BLUE, "icmp": ORANGE, "http": AQUA}


def label(row, big):
    name = f"{CHANNEL_LABEL[row['channel']]} {row['profile']}"
    if int(row["domains"]) > 1:
        name += f", {row['domains']} domains"
    if row["carrier"] == "upload":
        name = "HTTP upload"
    elif row["carrier"] not in USUAL:
        name += f", {WORDS.get(row['carrier'], row['carrier'])}"
    return name + (", 1 MB file" if big else ", 2 KB file" if row["profile"] == "stealth" else "")


def main():
    groups = OrderedDict()
    for r in read("results/router/router_runs.csv"):
        groups.setdefault((re.sub(r"-r\d+$", "", r["run"])), []).append(r)
    order = {"fast": 0, "slow": 1, "stealth": 2}
    groups = OrderedDict(sorted(groups.items(), key=lambda g: (
        g[1][0]["carrier"] not in USUAL, int(g[1][0]["bytes"]) > 100_000, int(g[1][0]["domains"]), order[g[1][0]["profile"]])))
    table = []
    for name, rows in groups.items():
        leaked = [int(r["bytes_leaked"]) for r in rows]
        size = int(rows[0]["bytes"])
        delays = [float(r["packet_to_block_ms"]) for r in rows if r["packet_to_block_ms"]]
        table.append({
            "run": name, "label": label(rows[0], size > 100_000), "channel": rows[0]["channel"],
            "carrier": rows[0]["carrier"], "repeats": len(rows),
            "file_bytes": size, "alerts": sum(int(r["blocked"]) for r in rows),
            "stopped_before_end": sum(int(r["bytes_leaked"]) < size for r in rows),
            "leaked_bytes_median": round(statistics.median(leaked)), "leaked_bytes_min": min(leaked),
            "leaked_bytes_max": max(leaked), "leaked_percent_median": round(100 * statistics.median(leaked) / size, 1),
            "budget": "/".join(sorted({r["budget"] for r in rows if r["budget"]})),
            "seconds_to_block_median": round(statistics.median(float(r["seconds_to_block"] or 0) for r in rows), 3),
            "packet_to_block_ms_median": round(statistics.median(delays), 1) if delays else "",
            "router_memory_mb": max(int(r["router_memory_mb"]) for r in rows)})
    write("results/router/router_table.csv", table)
    for r in table:
        print(f"{r['label']:<24} {r['repeats']}x  alerts {r['alerts']}  stopped {r['stopped_before_end']}  leaked "
              f"{r['leaked_bytes_median']} B ({r['leaked_percent_median']}%), {r['leaked_bytes_min']}-{r['leaked_bytes_max']}  "
              f"{r['budget']} budget at {r['seconds_to_block_median']} s")

    figure([r for r in table if r["carrier"] in USUAL], groups, "fig_router_leak")
    figure([r for r in table if r["carrier"] not in USUAL and r["channel"] == "http"], groups, "fig_router_web")
    figure([r for r in table if r["carrier"] not in USUAL and r["channel"] == "dns"], groups, "fig_router_dns")


def figure(table, groups, filename):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D
    style(plt)
    nothing = 500                       # a log scale has no 0, so "0" gets its own place left of the scale
    fig, ax = plt.subplots(figsize=(3.5, 0.24 * len(table) + 0.7))
    for i, r in enumerate(reversed(table)):
        for run in groups[r["run"]]:
            whole = int(run["bytes_leaked"]) >= int(run["bytes"])
            ax.scatter(int(run["bytes_leaked"]) or nothing, i, s=30, color="white" if whole else COLOR[r["channel"]],
                       edgecolor=COLOR[r["channel"]] if whole else "white", linewidth=1.3 if whole else 0.8, zorder=3)
        ax.annotate(f"{r['leaked_percent_median']:g}%", (1, i), xycoords=("axes fraction", "data"), xytext=(4, 0),
                    textcoords="offset points", va="center", fontsize=6.5, color=INK_2)
    ax.annotate("of file", (1, 1), xycoords="axes fraction", xytext=(4, 2), textcoords="offset points",
                fontsize=6.5, color=INK_2)
    ax.set_xscale("log")
    ax.set_xlim(1000, 30000)
    ax.set_xticks([1000, 3000, 10000, 30000], ["1 KB", "3 KB", "10 KB", "30 KB"])
    if any(r["leaked_bytes_min"] == 0 for r in table):
        ax.set_xlim(nothing * 0.85, 30000)
        ax.set_xticks([nothing, 1000, 3000, 10000, 30000], ["0", "1 KB", "3 KB", "10 KB", "30 KB"])
        ax.axvline(700, color=INK_2, linewidth=0.6, linestyle=(0, (2, 2)))
    ax.minorticks_off()
    ax.set_yticks(range(len(table)), [r["label"] for r in reversed(table)])
    ax.set_ylim(-0.6, len(table) - 0.4)
    ax.set_xlabel("File bytes that got out (log scale)")
    ax.grid(axis="x", visible=False)
    handles = [Line2D([], [], marker="o", linestyle="", markersize=5.5, color=INK_2, label="Cut off by the router"),
               Line2D([], [], marker="o", linestyle="", markersize=5.5, markerfacecolor="white", color=INK_2,
                      label="Whole file got out")]
    fig.legend(handles=handles, loc="lower center", bbox_to_anchor=(0.5, 0.9), ncol=2, handletextpad=0.2)
    save(plt, fig, filename)


if __name__ == "__main__":
    main()
