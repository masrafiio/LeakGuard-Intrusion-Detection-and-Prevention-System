#!/usr/bin/env python3
"""Trains the AI model (Local Outlier Factor, see ai_detector.py) on the normal pcaps and saves
it as a small JSON file, so router_guard.py can use it on a router without scikit-learn.

A fourth model, "web", learns normal web addresses for router_guard.py only. It comes from its own
recording of ordinary plain-HTTP traffic (normal_web.sh learn), because the normal pcaps hold few web
addresses. ai_detector.py does not use it.

The file holds, per protocol: the scaled normal events, each one's distance to its 20th nearest
neighbour, its local density, the scaling numbers and scikit-learn's default threshold.

Usage (on the insider VM, inside this folder):
    python3 export_model.py --home 192.168.160.130

Writes model.json. It contains only numbers (lengths, entropy, counts), no website names.
"""
import argparse
import glob
import json
import os

import router_guard as rg
from ai_detector import FEATURES, LOG_FEATURES, PROTOCOLS, Model, extract, prepare

FEATURES["web"] = rg.WEB_FEATURES
LOG_FEATURES |= {"address_length", "parts", "longest_part", "addresses_per_host"}


def web_addresses(pcap, home, window, most=500):
    """The measurements of the different web addresses in a recording, evenly thinned out to keep the router fast."""
    extractor, found = rg.Extractor(home + "/32", window), {}
    for frame, t in rg.read_pcap(pcap):
        for e in extractor.rest_of_web(frame, t):
            if e.features:
                found.setdefault((e.dest, e.content), e.features)
    rows, step = list(found.values()), max(1, len(found) / most)
    return [rows[int(i * step)] for i in range(min(most, len(rows)))]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcaps", nargs="*", help="default: pcaps/normal*.pcap")
    ap.add_argument("--home", required=True, help="IP of the machine whose normal traffic was recorded")
    ap.add_argument("--web", default="pcaps/web/learn.pcap", help="recording of normal_web.sh learn")
    ap.add_argument("--web-home", default="10.10.10.10", help="IP of the insider in that recording")
    ap.add_argument("--window", type=float, default=60)
    ap.add_argument("--out", default="model.json")
    args = ap.parse_args()

    paths = args.pcaps or sorted(glob.glob("pcaps/normal*.pcap"))
    if not paths:
        raise SystemExit("no normal pcaps found")
    events = [e for p in paths for e in extract(p, args.home, args.window)]
    out = {"window": args.window, "protocols": {}}
    for proto in PROTOCOLS + ["web"]:
        rows = (web_addresses(args.web, args.web_home, args.window) if proto == "web"
                else [e.features for e in events if e.proto == proto])
        if len(rows) < 4:
            print(f"{proto}: only {len(rows)} normal events - skipped, the router will not score it")
            continue
        m = Model("lof").fit(rows, proto)
        k = int(m.model.n_neighbors_)
        out["protocols"][proto] = {
            "features": FEATURES[proto],
            "log": [f in LOG_FEATURES for f in FEATURES[proto]],
            "mean": m.scaler.mean_.tolist(),
            "scale": m.scaler.scale_.tolist(),
            "k": k,
            "threshold": float(m.threshold),
            "points": m.scaler.transform(prepare(rows, proto)).tolist(),
            "k_distance": m.model._distances_fit_X_[:, k - 1].tolist(),
            "density": m.model._lrd.tolist(),
        }
        print(f"{proto}: {len(rows)} normal {'addresses' if proto == 'web' else 'events'}, k={k}, threshold={m.threshold}")
    with open(args.out, "w") as f:
        json.dump(out, f)
    print(f"saved {args.out} ({os.path.getsize(args.out) / 1024:.0f} KB)")


if __name__ == "__main__":
    main()
