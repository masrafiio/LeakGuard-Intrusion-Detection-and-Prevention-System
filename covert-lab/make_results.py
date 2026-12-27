#!/usr/bin/env python3
"""Collects every result into tables and draws the figures for the paper.

Run on the INSIDER VM after replay.py, detector.py (v1 and v2), sensitivity.py and ai_detector.py:
    python3 make_results.py

Writes
  results/main_results.csv    one row per exfiltration run: speed, Suricata, detector v1, v2 and AI (v3)
  results/false_alarms.csv    false alarms of v1, v2 and AI on lab and real normal traffic
  results/figures/*.png/.pdf  needs matplotlib:  sudo apt install -y python3-matplotlib
"""
import csv
import os
import statistics
from collections import defaultdict

BLUE, ORANGE, AQUA = "#2a78d6", "#eb6834", "#1baf7a"     # categorical slots 1-3 (validated as a set)
INK, INK_2, GRID = "#0b0b0b", "#52514e", "#e4e3df"
NORMAL_GRAY = "#8a8984"                                   # context line for normal traffic, not a series hue
DETECTORS = [("v1", "Detector v1", BLUE), ("v2", "Detector v2", ORANGE), ("ai", "AI detector (v3)", AQUA)]
BUDGET = 4096
CHANNELS = ["dns", "icmp", "http"]
CHANNEL_LABEL = {"dns": "DNS", "icmp": "ICMP", "http": "HTTP"}
PROFILE_COLOR = {"fast": BLUE, "slow": ORANGE, "stealth": AQUA}


def read(path):
    if not os.path.exists(path):
        print(f"  (missing {path})")
        return []
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def write(path, rows):
    if not rows:
        return
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)
    print(f"saved {path}")


def build_tables():
    speeds = defaultdict(list)
    for r in read("results/runs.csv"):
        speeds[(r["channel"], r["profile"])].append(float(r["throughput_Bps"]))
    suricata = {r["pcap"]: r for r in read("results/suricata_summary.csv")}
    v1 = {r["pcap"]: r for r in read("results/v1/detector_summary.csv")}
    v2 = {r["pcap"]: r for r in read("results/v2/detector_summary.csv")}
    ai = {r["pcap"]: r for r in read("results/ai/detector_summary.csv")}

    main_rows = []
    order = [f"{c}-{p}" for c in CHANNELS for p in ("fast", "slow", "stealth")]
    for name in [n for n in order if n in v1]:
        channel, profile = name.split("-", 1)
        values = speeds.get((channel, profile), [])
        mean = statistics.mean(values) if values else None
        main_rows.append({
            "run": name, "channel": channel, "profile": profile,
            "repeats": len(values),
            "throughput_Bps_mean": round(mean, 1) if mean else "",
            "throughput_Bps_min": round(min(values), 1) if values else "",
            "throughput_Bps_max": round(max(values), 1) if values else "",
            "hours_to_steal_1MB": round(1_000_000 / mean / 3600, 2) if mean else "",
            "suricata": suricata.get(name, {}).get("verdict", ""),
            "detector_v1": v1[name]["verdict"],
            "v1_first_alert_s": v1[name]["first_alert_s"],
            "detector_v2": v2.get(name, {}).get("verdict", ""),
            "v2_first_alert_s": v2.get(name, {}).get("first_alert_s", ""),
            "detector_ai": ai.get(name, {}).get("verdict", ""),
            "ai_first_alert_s": ai.get(name, {}).get("first_alert_s", ""),
            "ai_leak_before_alert_bytes": ai.get(name, {}).get("leak_before_alert_bytes", ""),
        })

    false_alarm_rows = []
    for traffic, label in (("normal", "lab normal traffic"), ("normal-real", "real browsing")):
        for version, table in (("v1", v1), ("v2", v2), ("ai", ai)):
            if traffic not in table:
                continue
            r = table[traffic]
            events = sum(int(r[f"{p}_events"]) for p in CHANNELS)
            flagged = sum(int(r[f"{p}_flagged"]) for p in CHANNELS)
            false_alarm_rows.append({"traffic": label, "detector": version, "events": events,
                                     "false_alarms": flagged,
                                     "false_alarm_percent": round(100 * flagged / events, 2) if events else 0})
    return main_rows, false_alarm_rows


# ---------------- figures ----------------

def style(plt):
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 8, "axes.titlesize": 8,
        "axes.edgecolor": INK_2, "axes.labelcolor": INK, "text.color": INK,
        "xtick.color": INK_2, "ytick.color": INK_2,
        "axes.spines.top": False, "axes.spines.right": False,
        "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True,
        "legend.frameon": False, "savefig.dpi": 300, "savefig.bbox": "tight",
    })


def save(plt, fig, name):
    os.makedirs("results/figures", exist_ok=True)
    for ext in ("png", "pdf"):
        fig.savefig(f"results/figures/{name}.{ext}")
    plt.close(fig)
    print(f"saved results/figures/{name}.png and .pdf")


def short(value):
    return f"{value / 1000:.0f}k" if value >= 1000 else (f"{value:.0f}" if value >= 10 else f"{value:.1f}")


def fig_throughput(plt, main_rows):
    from matplotlib.lines import Line2D
    fig, ax = plt.subplots(figsize=(3.5, 1.9))
    rows_y = {c: i for i, c in enumerate(reversed(CHANNELS))}     # DNS at the top
    present = []
    for channel in CHANNELS:
        points = [(r["profile"], float(r["throughput_Bps_mean"])) for r in main_rows
                  if r["channel"] == channel and r["throughput_Bps_mean"] != ""]
        if not points:
            continue
        xs = [v for _, v in points]
        ax.plot([min(xs), max(xs)], [rows_y[channel]] * 2, color=GRID, linewidth=2, zorder=1)
        for profile, value in points:
            ax.scatter(value, rows_y[channel], s=40, color=PROFILE_COLOR[profile],
                       edgecolor="white", linewidth=1, zorder=3)
            ax.annotate(short(value), (value, rows_y[channel]), xytext=(0, 7), textcoords="offset points",
                        ha="center", fontsize=6.5, color=INK_2)
            if profile not in present:
                present.append(profile)
    ax.set_xscale("log")
    ax.set_yticks(list(rows_y.values()), [CHANNEL_LABEL[c] for c in rows_y])
    ax.set_ylim(-0.6, len(CHANNELS) - 0.3)
    ax.set_xlabel("Throughput (bytes/s, log scale)")
    ax.grid(axis="y", visible=False)
    order = [p for p in ("fast", "slow", "stealth") if p in present]
    handles = [Line2D([], [], marker="o", linestyle="", markersize=6, color=PROFILE_COLOR[p],
                      label=p.capitalize()) for p in order]
    ax.legend(handles=handles, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=len(order),
              handletextpad=0.2, columnspacing=1.2)
    save(plt, fig, "fig_throughput")


def fig_false_alarms(plt, false_alarm_rows):
    traffics = [("lab normal traffic", "Lab normal traffic"), ("real browsing", "Real browsing")]
    traffics = [t for t in traffics if any(r["traffic"] == t[0] for r in false_alarm_rows)]
    detectors = [d for d in DETECTORS if any(r["detector"] == d[0] for r in false_alarm_rows)]
    fig, ax = plt.subplots(figsize=(3.5, 1.9))
    width, all_values = 0.75 / len(detectors), []
    for i, (version, label, color) in enumerate(detectors):
        values = [next((float(r["false_alarm_percent"]) for r in false_alarm_rows
                        if r["traffic"] == key and r["detector"] == version), 0.0) for key, _ in traffics]
        xs = [j + (i - (len(detectors) - 1) / 2) * (width + 0.02) for j in range(len(traffics))]
        ax.bar(xs, values, width, color=color, edgecolor="white", linewidth=1, label=label)
        for x, value in zip(xs, values):
            ax.annotate(f"{value:.1f}%", (x, value), xytext=(0, 2), textcoords="offset points",
                        ha="center", va="bottom", fontsize=6.5, color=INK_2)
        all_values += values
    ax.set_xticks(range(len(traffics)), [label for _, label in traffics])
    ax.set_ylabel("Events wrongly flagged (%)")
    ax.set_ylim(0, max(5, max(all_values) * 1.3))
    ax.grid(axis="x", visible=False)
    ax.legend(loc="upper left")
    save(plt, fig, "fig_false_alarms")


def fig_sensitivity(plt, sensitivity_rows):
    panels = [("v1", "dns_entropy", "(a) Detector v1: entropy threshold (bits/char)", False),
              ("v2", "dns_unique", "(b) Detector v2: burst threshold (odd names per 60 s)", True)]
    panels = [p for p in panels if any(r["version"] == p[0] and r["parameter"] == p[1] for r in sensitivity_rows)]
    if not panels:
        return
    fig, axes = plt.subplots(1, len(panels), figsize=(3.5 * len(panels), 2.1), sharey=True, squeeze=False)
    for ax, (version, param, title, log_x) in zip(axes[0], panels):
        rows = [r for r in sensitivity_rows if r["version"] == version and r["parameter"] == param]
        xs = [float(r["value"]) for r in rows]
        ax.plot(xs, [float(r["detected_percent"]) for r in rows], color=BLUE, marker="o", markersize=5,
                linewidth=1.5, label="Exfiltration runs detected")
        if rows[0].get("false_alarm_percent_normal-real", "") != "":
            ax.plot(xs, [float(r["false_alarm_percent_normal-real"]) for r in rows], color=ORANGE, marker="o",
                    markersize=5, linewidth=1.5, label="False alarms, real browsing (% of lookups)")
        default = next((float(r["value"]) for r in rows if r["is_default"] == "True"), None)
        if default is not None:
            ax.axvline(default, color=INK_2, linestyle=":", linewidth=0.8, zorder=1)
            ax.annotate("default", (default, 100), xytext=(3, -2), textcoords="offset points",
                        fontsize=6.5, color=INK_2, va="top")
        if log_x:
            ax.set_xscale("log", base=2)
            ax.minorticks_off()
        ax.set_xticks(xs, [f"{x:g}" for x in xs])
        ax.set_ylim(-5, 108)
        ax.set_title(title, loc="left")
    axes[0][0].set_ylabel("Percent")
    handles, labels = axes[0][0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", bbox_to_anchor=(0.5, 0.98), ncol=len(labels))
    save(plt, fig, "fig_sensitivity")


def fig_leak_budget(plt, ai_events):
    """AI detector v3: unusual bytes collected by one destination over time. Every attack crosses
    the 4 KB budget line (= alert); normal traffic stays near zero."""
    from matplotlib.lines import Line2D
    series = defaultdict(list)
    for r in ai_events:
        series[(r["pcap"], r["protocol"])].append((max(float(r["time_s"]), 1e-3), int(r["budget_used_bytes"])))
    fig, axes = plt.subplots(1, len(CHANNELS), figsize=(7.16, 2.0), sharey=True)
    fig.subplots_adjust(wspace=0.18)
    profiles_seen = []
    for ax, channel in zip(axes, CHANNELS):
        normal_max = 0
        for (pcap, proto), points in sorted(series.items()):
            if proto != channel:
                continue
            if pcap.startswith("normal"):
                color, width, z = NORMAL_GRAY, 1.2, 2
                normal_max = max([normal_max] + [used for _, used in points])
            elif pcap.split("-", 1)[0] == channel:
                profile = pcap.split("-", 1)[1]
                color, width, z = PROFILE_COLOR[profile], 1.5, 3
                if profile not in profiles_seen:
                    profiles_seen.append(profile)
            else:
                continue
            xs, ys, top = [1e-3], [0], 0
            for t, used in points:
                top = max(top, used)
                xs.append(t)
                ys.append(top)
            xs.append(1e3)
            ys.append(top)
            ax.step(xs, ys, where="post", color=color, linewidth=width, zorder=z)
        ax.axhline(BUDGET, color=INK_2, linestyle="--", linewidth=0.8, zorder=1)
        ax.set_xscale("log")
        ax.set_xlim(1e-3, 1e3)
        ax.set_ylim(0, 6000)
        ax.set_yticks([0, 2000, 4000, 6000], ["0", "2 KB", "4 KB", "6 KB"])
        ax.set_title(f"{CHANNEL_LABEL[channel]}  \u00b7  normal max {normal_max} B", loc="left")
        ax.set_xlabel("Seconds since start (log scale)")
        ax.grid(axis="x", visible=False)
    axes[0].set_ylabel("Unusual bytes, one destination")
    axes[0].annotate("4 KB budget", (0.15, BUDGET), xytext=(0, 3), textcoords="offset points",
                     fontsize=6.5, color=INK_2, va="bottom")
    order = [p for p in ("fast", "slow", "stealth") if p in profiles_seen]
    handles = [Line2D([], [], color=PROFILE_COLOR[p], linewidth=1.5, label=f"{p.capitalize()} exfiltration")
               for p in order]
    handles.append(Line2D([], [], color=NORMAL_GRAY, linewidth=1.2, label="Normal traffic (lab and real)"))
    fig.legend(handles=handles, loc="lower center", bbox_to_anchor=(0.5, 0.98), ncol=len(handles))
    save(plt, fig, "fig_leak_budget")


def main():
    main_rows, false_alarm_rows = build_tables()
    write("results/main_results.csv", main_rows)
    write("results/false_alarms.csv", false_alarm_rows)

    print(f"\n{'run':<12} {'bytes/s':>10} {'1 MB takes':>11}  {'Suricata':<9} {'v1':<9} {'v2':<9} "
          f"{'AI (v3)':<9} {'AI alert':>9} {'leaked':>8}")
    for r in main_rows:
        hours = f"{r['hours_to_steal_1MB']} h" if r["hours_to_steal_1MB"] != "" else ""
        leaked = f"{r['ai_leak_before_alert_bytes']} B" if r["ai_leak_before_alert_bytes"] != "" else ""
        print(f"{r['run']:<12} {str(r['throughput_Bps_mean']):>10} {hours:>11}  {r['suricata']:<9} "
              f"{r['detector_v1']:<9} {r['detector_v2']:<9} {r['detector_ai']:<9} "
              f"{str(r['ai_first_alert_s']):>9} {leaked:>8}")
    print()
    for r in false_alarm_rows:
        print(f"false alarms {r['detector']} on {r['traffic']:<19}: {r['false_alarms']}/{r['events']} "
              f"({r['false_alarm_percent']}%)")
    print()

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib is not installed - run:  sudo apt install -y python3-matplotlib   then run this again")
        return
    style(plt)
    if main_rows:
        fig_throughput(plt, main_rows)
    if false_alarm_rows:
        fig_false_alarms(plt, false_alarm_rows)
    sensitivity_rows = read("results/sensitivity.csv")
    if sensitivity_rows:
        fig_sensitivity(plt, sensitivity_rows)
    ai_events = read("results/ai/detector_events.csv")
    if ai_events:
        fig_leak_budget(plt, ai_events)


if __name__ == "__main__":
    main()
