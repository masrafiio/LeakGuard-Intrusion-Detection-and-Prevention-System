#!/usr/bin/env python3
"""AI detector (version 3): a machine-learning model learns what NORMAL traffic looks like,
and a leak budget decides when to raise an alert.

Step 1 - the AI model (Local Outlier Factor, unsupervised)
  Every DNS query, ping and HTTP request leaving the insider becomes a row of numbers
  (FEATURES below). One model per protocol is trained on the normal pcaps only: it never sees
  an attack, so nobody tells it what exfiltration looks like. For a new event it measures how
  far the event is from its 20 nearest normal neighbours, compared with how close those
  neighbours are to each other. Far away from everything normal = "unusual".
  Settings are scikit-learn's defaults (20 neighbours, unusual when the LOF score is above 1.5),
  not tuned by us.

Step 2 - the leak budget
  One unusual event is not an alert (real websites do unusual things too). Instead, every
  unusual event adds its NEW content to a budget for its destination:
      DNS  = characters of the subdomain      (per resolver + domain)
      ICMP = bytes of the ping payload        (per destination IP)
      HTTP = characters of the cookie values  (per destination IP)
  Content already seen is not counted twice. When one destination collects more than 4096
  bytes within 24 hours, an alert is raised. 4 KB per domain per day is the limit proposed by
  Paxson et al. (USENIX Security 2013). So however slowly an attacker sends, they can leak only
  about 4 KB to one destination before being caught.

Fair testing
  A normal event is never scored by a model that saw it: normal traffic is split into two
  halves by time (2-fold cross-validation). Train on one half, score the other, then swap.
  Attack pcaps are scored by a model trained on all normal traffic.
  For comparison, the same pipeline is also run with an Isolation Forest.

Usage (on the insider VM, inside this folder):
    sudo apt install -y python3-sklearn
    python3 ai_detector.py --home 192.168.160.130

Writes to results/ai/:
  detector_summary.csv   same columns as detector.py (plus a few), read by make_results.py
  detector_events.csv    every event: features, model score, unusual?, budget used, alert?
  model_comparison.csv   Local Outlier Factor vs Isolation Forest
  budget_sweep.csv       detection and false alerts for other budget sizes
"""
import argparse
import collections
import csv
import glob
import os
import warnings

import numpy as np
from scapy.all import DNS, ICMP, IP, TCP, UDP, PcapReader, Raw
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler

from detector import Window, cookies, entropy, first_question, split_domain

warnings.filterwarnings("ignore")      # small training sets make scikit-learn print size warnings

FEATURES = {
    "dns": ["name_length", "labels", "longest_label", "entropy", "digit_ratio", "vowel_ratio",
            "names_per_domain"],
    "icmp": ["payload_length", "entropy", "printable_ratio", "pings_per_host"],
    "http": ["cookies", "cookie_length", "longest_value", "entropy", "values_per_cookie"],
}
# sizes and counts are compared on a log scale (60 vs 30 characters matters, 1060 vs 1030 does not)
LOG_FEATURES = {"name_length", "labels", "longest_label", "names_per_domain", "payload_length",
                "pings_per_host", "cookies", "cookie_length", "longest_value", "values_per_cookie"}
MIN_SCALE = 0.1          # differences smaller than 0.1 (bits, ratio or log2 units) count as noise
PROTOCOLS = list(FEATURES)
VOWELS = set("aeiou")
BUDGET = 4096            # bytes per destination per 24 h (Paxson et al. 2013)
BUDGET_WINDOW = 24 * 3600
BUDGET_SWEEP = [512, 1024, 2048, 4096, 8192, 16384]

Event = collections.namedtuple("Event", "time proto item features dest content")


def ratio(part, whole):
    return part / whole if whole else 0.0


def extract(pcap, home, window):
    """Every DNS query, ping and HTTP request sent by `home`, as a list of Events."""
    names, pings, values = Window(window), Window(window), Window(window)
    events, first_time = [], None
    for packet in PcapReader(pcap):
        if IP not in packet:
            continue
        t = float(packet.time)
        if first_time is None:
            first_time = t
        if packet[IP].src != home:
            continue
        rel, dst = round(t - first_time, 3), packet[IP].dst

        if UDP in packet and packet[UDP].dport == 53 and DNS in packet and packet[DNS].qr == 0:
            question = first_question(packet[DNS])
            if question is None:
                continue
            name = question.qname.decode(errors="replace").rstrip(".").lower()
            domain, sub = split_domain(name)
            text = "".join(sub)                       # ALL subdomain labels, not only the longest
            letters = [c for c in text if c.isalpha()]
            features = [len(name), len(sub), max(map(len, sub), default=0), entropy(text),
                        ratio(sum(c.isdigit() for c in text), len(text)),
                        ratio(sum(c in VOWELS for c in letters), len(letters)),
                        names.add((dst, domain), t, name)]
            events.append(Event(rel, "dns", name, features, f"{dst} {domain}", text))

        elif ICMP in packet and packet[ICMP].type == 8:
            payload = bytes(packet[ICMP].payload)
            features = [len(payload), entropy(payload),
                        ratio(sum(32 <= b < 127 for b in payload), len(payload)),
                        pings.add(dst, t, t)]
            events.append(Event(rel, "icmp", f"ping {len(payload)} bytes", features, f"{dst} icmp", payload))

        elif (TCP in packet and packet[TCP].dport == 80 and Raw in packet
              and packet[Raw].load.startswith((b"GET ", b"POST ", b"HEAD "))):
            pairs = list(cookies(packet[Raw].load))
            longest = max((v for _, v in pairs), key=len, default="")
            churn = max([values.add((dst, n), t, v) for n, v in pairs], default=0)
            features = [len(pairs), sum(len(v) for _, v in pairs), len(longest), entropy(longest), churn]
            request_line = packet[Raw].load.split(b"\r\n", 1)[0].decode(errors="replace")
            events.append(Event(rel, "http", request_line, features, f"{dst} http", "".join(v for _, v in pairs)))
    return events



def prepare(rows, proto):
    X = np.array(rows, dtype=float)
    for j, feature in enumerate(FEATURES[proto]):
        if feature in LOG_FEATURES:
            X[:, j] = np.log2(1 + X[:, j])
    return X


class Model:
    """Wraps a scikit-learn novelty detector. score(): higher = more unusual."""

    def __init__(self, kind, seed=0):
        self.kind, self.seed = kind, seed

    def fit(self, rows, proto):
        self.proto = proto
        X = prepare(rows, proto)
        self.scaler = StandardScaler().fit(X)
        self.scaler.scale_ = np.maximum(self.scaler.scale_, MIN_SCALE)
        if self.kind == "lof":
            self.model = LocalOutlierFactor(n_neighbors=20, novelty=True)
        else:
            self.model = IsolationForest(n_estimators=200, random_state=self.seed)
        self.model.fit(self.scaler.transform(X))
        self.threshold = -self.model.offset_          # scikit-learn's default cut-off (1.5 for LOF, 0.5 for IF)
        return self

    def score(self, rows):
        return list(-self.model.score_samples(self.scaler.transform(prepare(rows, self.proto))))


def score_all(events, kind, seed=0):
    """Returns ({pcap: [score]}, {pcap: [unusual?]}). Normal pcaps are scored out-of-fold."""
    scores = {name: [None] * len(evs) for name, evs in events.items()}
    unusual = {name: [False] * len(evs) for name, evs in events.items()}
    normal = [n for n in events if n.startswith("normal")]

    def score_into(model, pairs):
        for (n, i), s in zip(pairs, model.score([events[n][i].features for n, i in pairs])):
            scores[n][i], unusual[n][i] = s, bool(s > model.threshold)

    for proto in PROTOCOLS:
        halves = ([], [])
        for name in normal:
            idx = [i for i, e in enumerate(events[name]) if e.proto == proto]
            halves[0].extend((name, i) for i in idx[:len(idx) // 2])
            halves[1].extend((name, i) for i in idx[len(idx) // 2:])
        everything = halves[0] + halves[1]
        if len(everything) < 4:
            print(f"  not enough normal {proto} events to train on - {proto} is not scored")
            continue
        for k in (0, 1):                              # 2-fold cross-validation on normal traffic
            train, test = halves[k], halves[1 - k]
            if test:
                model = Model(kind, seed).fit([events[n][i].features for n, i in (train or everything)], proto)
                score_into(model, test)
        model = Model(kind, seed).fit([events[n][i].features for n, i in everything], proto)
        attacks = [(n, i) for n in events if n not in normal for i, e in enumerate(events[n]) if e.proto == proto]
        if attacks:
            score_into(model, attacks)
    return scores, unusual


def leak_budget(events, unusual, budget):
    """Returns (budget used by the event's destination after each event, alert? per event)."""
    history = collections.defaultdict(collections.deque)
    totals, seen, over = collections.Counter(), collections.defaultdict(set), set()
    used, alerts = [], []
    for e, is_unusual in zip(events, unusual):
        if is_unusual and e.content not in seen[e.dest]:
            seen[e.dest].add(e.content)
            history[e.dest].append((e.time, len(e.content)))
            totals[e.dest] += len(e.content)
            while e.time - history[e.dest][0][0] > BUDGET_WINDOW:
                totals[e.dest] -= history[e.dest].popleft()[1]
            if totals[e.dest] > budget:
                over.add(e.dest)
        used.append(totals[e.dest])
        alerts.append(e.dest in over)
    return used, alerts


def load_runs(path="results/runs.csv"):
    if not os.path.exists(path):
        return {}
    with open(path, newline="") as f:
        return {r["run"]: r for r in csv.DictReader(f)}


def summarise(events, unusual, budget, runs):
    rows = []
    for name, evs in events.items():
        used, alerts = leak_budget(evs, unusual[name], budget)
        first = next((e.time for e, a in zip(evs, alerts) if a), "")
        row = {"pcap": name}
        for proto in PROTOCOLS:
            row[f"{proto}_events"] = sum(1 for e in evs if e.proto == proto)
            row[f"{proto}_flagged"] = sum(1 for e, a in zip(evs, alerts) if a and e.proto == proto)
        n_alerts = sum(alerts)
        row["rules_fired"] = f"leak_budget (x{n_alerts})" if n_alerts else ""
        row["first_alert_s"] = first
        row["verdict"] = "DETECTED" if n_alerts else "clean"
        row["unusual_events"] = sum(unusual[name])
        row["largest_budget_used_bytes"] = max(used, default=0)
        run = runs.get(name)
        if run and first != "":
            share = min(1.0, first / float(run["duration_s"])) if float(run["duration_s"]) else 1.0
            row["leak_before_alert_bytes"] = round(int(run["bytes"]) * share)
        else:
            row["leak_before_alert_bytes"] = ""
        rows.append(row)
    return rows


def write_csv(path, rows):
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(dict.fromkeys(k for r in rows for k in r)))
        writer.writeheader()
        writer.writerows(rows)


def total_events(row):
    return sum(row[f"{p}_events"] for p in PROTOCOLS)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcaps", nargs="*", help="default: pcaps/*.pcap (needs normal*.pcap for training)")
    ap.add_argument("--home", required=True, help="IP of the insider (the machine being watched)")
    ap.add_argument("--window", type=float, default=60, help="window for the rate features (default 60 s)")
    ap.add_argument("--seed", type=int, default=0, help="random seed for the Isolation Forest comparison")
    ap.add_argument("--out", default="results/ai")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    paths = args.pcaps or sorted(glob.glob("pcaps/*.pcap"))
    events = {os.path.splitext(os.path.basename(p))[0]: extract(p, args.home, args.window) for p in paths}
    if not any(n.startswith("normal") for n in events):
        ap.error("needs at least one normal*.pcap to learn what normal traffic looks like")
    for proto in PROTOCOLS:
        n = sum(1 for name, evs in events.items() if name.startswith("normal") for e in evs if e.proto == proto)
        print(f"training data: {n:>3} normal {proto.upper():<4} events   features: {', '.join(FEATURES[proto])}")
    runs = load_runs()

    # main result: Local Outlier Factor + leak budget
    scores, unusual = score_all(events, "lof")
    summary = summarise(events, unusual, BUDGET, runs)
    write_csv(os.path.join(args.out, "detector_summary.csv"), summary)
    with open(os.path.join(args.out, "detector_events.csv"), "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["pcap", "time_s", "protocol", "item", "destination", "lof_score", "unusual",
                         "budget_used_bytes", "alert", "features"])
        for name, evs in events.items():
            used, alerts = leak_budget(evs, unusual[name], BUDGET)
            for e, s, u, b, a in zip(evs, scores[name], unusual[name], used, alerts):
                writer.writerow([name, e.time, e.proto, e.item, e.dest, "" if s is None else round(s, 3),
                                 int(u), b, int(a),
                                 " ".join(f"{k}={round(v, 3)}" for k, v in zip(FEATURES[e.proto], e.features))])

    # comparison: Isolation Forest in the same pipeline
    _, unusual_if = score_all(events, "iforest", args.seed)
    summary_if = summarise(events, unusual_if, BUDGET, runs)
    comparison = []
    for model, rows in (("local_outlier_factor", summary), ("isolation_forest", summary_if)):
        for r in rows:
            comparison.append({"model": model, "pcap": r["pcap"], "events": total_events(r),
                               "unusual_events": r["unusual_events"],
                               "unusual_percent": round(100 * r["unusual_events"] / total_events(r), 2)
                               if total_events(r) else 0.0,
                               "verdict_with_budget": r["verdict"], "first_alert_s": r["first_alert_s"]})
    write_csv(os.path.join(args.out, "model_comparison.csv"), comparison)

    # how much the 4 KB budget matters
    sweep = []
    for budget in BUDGET_SWEEP:
        rows = summarise(events, unusual, budget, runs)
        attacks = [r for r in rows if not r["pcap"].startswith("normal")]
        normals = [r for r in rows if r["pcap"].startswith("normal")]
        stealth = next((r for r in rows if r["pcap"] == "dns-stealth"), {})
        sweep.append({"budget_bytes": budget, "is_default": budget == BUDGET,
                      "exfil_runs_detected": sum(r["verdict"] == "DETECTED" for r in attacks),
                      "exfil_runs_total": len(attacks),
                      "normal_pcaps_with_false_alert": sum(r["verdict"] == "DETECTED" for r in normals),
                      "missed_runs": " ".join(r["pcap"] for r in attacks if r["verdict"] == "clean"),
                      "first_alert_s_dns-stealth": stealth.get("first_alert_s", "")})
    write_csv(os.path.join(args.out, "budget_sweep.csv"), sweep)

    # ---- printout ----
    print(f"\nAI detector v3 = Local Outlier Factor + leak budget ({BUDGET} bytes per destination per day)")
    print(f"{'pcap':<12} {'unusual events':>15} {'alert at (s)':>13} {'leaked first':>13}  verdict")
    for r in summary:
        leaked = f"{r['leak_before_alert_bytes']} B" if r["leak_before_alert_bytes"] != "" else ""
        print(f"{r['pcap']:<12} {str(r['unusual_events']) + '/' + str(total_events(r)):>15} "
              f"{str(r['first_alert_s']):>13} {leaked:>13}  {r['verdict']}")
    for r in summary:
        if r["pcap"].startswith("normal"):
            print(f"  {r['pcap']}: largest budget used by one destination = {r['largest_budget_used_bytes']} B "
                  f"of {BUDGET} B")
    print("  (normal pcaps are scored out-of-fold: by a model that never saw them)")

    print("\nmodel comparison (same features, same budget):")
    print(f"{'pcap':<12} {'LOF unusual':>12} {'LOF verdict':>12} {'IF unusual':>12} {'IF verdict':>12}")
    for a, b in zip(summary, summary_if):
        n = total_events(a)
        lof, iso = f"{a['unusual_events']}/{n}", f"{b['unusual_events']}/{n}"
        print(f"{a['pcap']:<12} {lof:>12} {a['verdict']:>12} {iso:>12} {b['verdict']:>12}")

    print("\nbudget sweep (LOF):")
    for r in sweep:
        print(f"  budget {r['budget_bytes']:>6} B: detected {r['exfil_runs_detected']}/{r['exfil_runs_total']}  "
              f"false alerts on {r['normal_pcaps_with_false_alert']} normal pcaps  "
              f"stealth alert at {r['first_alert_s_dns-stealth'] or '-'} s  missed: {r['missed_runs'] or '-'}")
    print(f"\nsaved {args.out}/detector_summary.csv, detector_events.csv, model_comparison.csv, budget_sweep.csv")


if __name__ == "__main__":
    main()
