#!/usr/bin/env python3
"""Sensitivity analysis: re-runs the detector with different DNS thresholds to show how
detection and false alarms trade off. One threshold is changed at a time; the others stay
at their default values.

Run on the INSIDER VM:
    python3 sensitivity.py --home 192.168.160.130

Writes results/sensitivity.csv.
"""
import argparse
import csv
import glob
import os

from scapy.all import rdpcap

import detector

DEFAULTS = dict(window=60.0, dns_label_len=40, dns_entropy=3.5, dns_unique=20, dns_burst=False,
                http_churn=10, cookie_len=40, cookie_entropy=4.5)

# (detector version, threshold that is changed, values tried)
SWEEPS = [
    ("v1", "dns_entropy", [3.0, 3.5, 4.0, 4.5]),
    ("v2", "dns_entropy", [3.0, 3.5, 4.0, 4.5]),
    ("v2", "dns_unique", [5, 10, 20, 40, 80]),
    ("v2", "window", [15, 30, 60, 120]),
]


def rate(flagged, total):
    return round(100 * flagged / total, 2) if total else ""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--home", required=True, help="IP of the insider")
    ap.add_argument("pcaps", nargs="*", help="default: pcaps/*.pcap")
    args = ap.parse_args()

    paths = args.pcaps or sorted(glob.glob("pcaps/*.pcap"))
    print(f"loading {len(paths)} pcaps ...")
    packets = {os.path.splitext(os.path.basename(p))[0]: rdpcap(p) for p in paths}
    exfil_runs = [name for name in packets if not name.startswith("normal")]

    rows = []
    for version, param, values in SWEEPS:
        for value in values:
            settings = dict(DEFAULTS, home=args.home, dns_burst=(version == "v2"))
            settings[param] = value
            results = {name: detector.analyse(pkts, argparse.Namespace(**settings))
                       for name, pkts in packets.items()}

            detected = [n for n in exfil_runs if any(e[5] for e in results[n])]
            row = {
                "version": version, "parameter": param, "value": value,
                "is_default": value == DEFAULTS[param],
                "exfil_runs_detected": len(detected), "exfil_runs_total": len(exfil_runs),
                "detected_percent": rate(len(detected), len(exfil_runs)),
                "missed_runs": " ".join(n for n in exfil_runs if n not in detected),
            }
            for normal in ("normal", "normal-real"):
                if normal in results:
                    events = results[normal]
                    row[f"false_alarm_percent_{normal}"] = rate(sum(1 for e in events if e[5]), len(events))
            for run in ("dns-slow", "dns-stealth"):
                if run in results:
                    first = next((e[0] for e in results[run] if e[5]), "")
                    row[f"first_alert_s_{run}"] = first
            rows.append(row)
            print(f"{version} {param}={value:<6} detected {len(detected)}/{len(exfil_runs)}  "
                  f"false alarms lab {row.get('false_alarm_percent_normal', '-')}%  "
                  f"real {row.get('false_alarm_percent_normal-real', '-')}%  "
                  f"missed: {row['missed_runs'] or '-'}")

    os.makedirs("results", exist_ok=True)
    fields = list(dict.fromkeys(key for row in rows for key in row))
    with open("results/sensitivity.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    print("saved results/sensitivity.csv")


if __name__ == "__main__":
    main()
