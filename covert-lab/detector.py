#!/usr/bin/env python3
"""Simple, explainable detector for covert data exfiltration in pcap files
(fixed threshold rules, no machine learning, no training data).

Rules (every threshold can be changed with an option, see --help):
  dns_long_label      a subdomain label longer than --dns-label-len characters
  dns_random_label    a label of 16+ characters whose Shannon entropy is above --dns-entropy bits/char
  dns_many_names      more than --dns-unique different names under one domain within --window seconds
  icmp_odd_payload    a ping whose payload is not the standard Linux or Windows ping pattern
  http_cookie_churn   one cookie taking more than --http-churn different values within --window seconds
  http_random_cookie  a cookie value of --cookie-len+ characters with entropy above --cookie-entropy

With --dns-burst (version 2), long or random-looking DNS names are no longer flagged one by one.
They only count when more than --dns-unique such names under one domain appear within --window
seconds (rule dns_odd_burst). Real websites use a few random-looking CDN names; exfiltration
produces hundreds.

Usage:
    python3 detector.py --home 192.168.160.130 pcaps/*.pcap                (version 1)
    python3 detector.py --home 192.168.160.130 --dns-burst pcaps/*.pcap    (version 2)

Writes results/detector_summary.csv (one line per pcap) and results/detector_events.csv
(every DNS query, ping and HTTP request with its length, entropy and the rules it triggered).
"""
import argparse
import collections
import csv
import math
import os

from scapy.all import DNS, ICMP, IP, TCP, UDP, PcapReader, Raw

TWO_LEVEL_SUFFIXES = {"ac.bd", "com.bd", "gov.bd", "edu.bd", "net.bd", "org.bd", "co.uk", "ac.uk", "com.au"}
WINDOWS_PING = b"abcdefghijklmnopqrstuvw" * 3


def entropy(text):
    """Shannon entropy in bits per character (higher = more random-looking)."""
    if not text:
        return 0.0
    counts = collections.Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def split_domain(name):
    """'abc.def.example.com' -> ('example.com', ['abc', 'def'])"""
    labels = name.split(".")
    keep = 3 if ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES else 2
    return ".".join(labels[-keep:]), labels[:-keep]


def is_standard_ping(payload):
    if payload == WINDOWS_PING[:len(payload)]:
        return True
    # Linux ping: an 8- or 16-byte timestamp, then every byte equals its own offset (0x10, 0x11, ...)
    return any(len(payload) > ts and all(payload[i] == i & 0xFF for i in range(ts, len(payload)))
               for ts in (8, 16))


def first_question(dns):
    qd = dns.qd
    if isinstance(qd, list):     # newer Scapy versions return a list
        return qd[0] if qd else None
    return qd


def cookies(http_request):
    for line in http_request.split(b"\r\n")[1:]:
        if line.lower().startswith(b"cookie:"):
            for part in line[7:].decode(errors="replace").split(";"):
                name, _, value = part.strip().partition("=")
                if name:
                    yield name, value


class Window:
    """Counts how many different values a key had inside a sliding time window."""

    def __init__(self, seconds):
        self.seconds = seconds
        self.items = collections.defaultdict(collections.deque)

    def add(self, key, t, value):
        dq = self.items[key]
        dq.append((t, value))
        while dq and t - dq[0][0] > self.seconds:
            dq.popleft()
        return len({v for _, v in dq})


def analyse(pcap, args):
    """Returns a list of events: (time_s, protocol, item, length, entropy, [rules]).
    `pcap` is a file path, or a list of packets that were already loaded."""
    dns_names, odd_names, cookie_values = Window(args.window), Window(args.window), Window(args.window)
    events, first_time = [], None
    for packet in (PcapReader(pcap) if isinstance(pcap, str) else pcap):
        if IP not in packet:
            continue
        t = float(packet.time)
        if first_time is None:
            first_time = t
        if packet[IP].src != args.home:      # only look at traffic leaving the insider
            continue
        rel, dst = round(t - first_time, 3), packet[IP].dst

        if UDP in packet and packet[UDP].dport == 53 and DNS in packet and packet[DNS].qr == 0:
            question = first_question(packet[DNS])
            if question is None:
                continue
            name = question.qname.decode(errors="replace").rstrip(".").lower()
            domain, sub = split_domain(name)
            longest = max(sub, key=len, default="")
            score = entropy(longest)
            odd = []
            if len(longest) > args.dns_label_len:
                odd.append("dns_long_label")
            if len(longest) >= 16 and score > args.dns_entropy:
                odd.append("dns_random_label")
            if args.dns_burst:
                # version 2: odd-looking names only count when many of them hit one domain in a short time
                burst = odd and odd_names.add((dst, domain), t, name) > args.dns_unique
                rules = ["dns_odd_burst"] if burst else []
            else:
                rules = odd
            if dns_names.add((dst, domain), t, name) > args.dns_unique:
                rules.append("dns_many_names")
            events.append((rel, "dns", name, len(longest), score, rules))

        elif ICMP in packet and packet[ICMP].type == 8:
            payload = bytes(packet[ICMP].payload)
            rules = [] if is_standard_ping(payload) else ["icmp_odd_payload"]
            events.append((rel, "icmp", f"ping {len(payload)} bytes", len(payload), entropy(payload), rules))

        elif (TCP in packet and packet[TCP].dport == 80 and Raw in packet
              and packet[Raw].load.startswith((b"GET ", b"POST ", b"HEAD "))):
            rules, longest_value = set(), ""
            for cookie_name, value in cookies(packet[Raw].load):
                if cookie_values.add((dst, cookie_name), t, value) > args.http_churn:
                    rules.add("http_cookie_churn")
                if len(value) >= args.cookie_len and entropy(value) > args.cookie_entropy:
                    rules.add("http_random_cookie")
                longest_value = max(longest_value, value, key=len)
            request_line = packet[Raw].load.split(b"\r\n", 1)[0].decode(errors="replace")
            events.append((rel, "http", request_line, len(longest_value), entropy(longest_value), sorted(rules)))
    return events


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcaps", nargs="+")
    ap.add_argument("--home", required=True, help="IP of the insider (the machine being watched)")
    ap.add_argument("--window", type=float, default=60, help="sliding window in seconds (default 60)")
    ap.add_argument("--dns-label-len", type=int, default=40)
    ap.add_argument("--dns-entropy", type=float, default=3.5)
    ap.add_argument("--dns-unique", type=int, default=20)
    ap.add_argument("--dns-burst", action="store_true", help="version 2 DNS rule (see above)")
    ap.add_argument("--http-churn", type=int, default=10)
    ap.add_argument("--cookie-len", type=int, default=40)
    ap.add_argument("--cookie-entropy", type=float, default=4.5)
    ap.add_argument("--out", default="results")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    summary = []
    with open(os.path.join(args.out, "detector_events.csv"), "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["pcap", "time_s", "protocol", "item", "length", "entropy", "flagged", "rules"])
        for pcap in args.pcaps:
            name = os.path.splitext(os.path.basename(pcap))[0]
            events = analyse(pcap, args)
            row = {"pcap": name}
            for proto in ("dns", "icmp", "http"):
                mine = [e for e in events if e[1] == proto]
                row[f"{proto}_events"] = len(mine)
                row[f"{proto}_flagged"] = sum(1 for e in mine if e[5])
            flagged = [e for e in events if e[5]]
            rule_counts = collections.Counter(rule for e in flagged for rule in e[5])
            row["rules_fired"] = " | ".join(f"{r} (x{n})" for r, n in rule_counts.most_common())
            row["first_alert_s"] = flagged[0][0] if flagged else ""
            row["verdict"] = "DETECTED" if flagged else "clean"
            summary.append(row)
            for e in events:
                writer.writerow([name, e[0], e[1], e[2], e[3], round(e[4], 3), int(bool(e[5])), " ".join(e[5])])

    with open(os.path.join(args.out, "detector_summary.csv"), "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=summary[0])
        writer.writeheader()
        writer.writerows(summary)

    print(f"{'pcap':<12} {'DNS':>9} {'ICMP':>9} {'HTTP':>9}  {'1st alert':>9}  verdict")
    for row in summary:
        cells = [f"{row[p + '_flagged']}/{row[p + '_events']}" for p in ("dns", "icmp", "http")]
        print(f"{row['pcap']:<12} {cells[0]:>9} {cells[1]:>9} {cells[2]:>9}  {str(row['first_alert_s']):>9}  {row['verdict']}")
        if row["rules_fired"]:
            print(f"{'':12} rules: {row['rules_fired']}")
    print("\n(cells = flagged/total events; for the 'normal' pcap, flagged/total is the false-alarm rate)")
    print(f"saved {args.out}/detector_summary.csv and {args.out}/detector_events.csv")


if __name__ == "__main__":
    main()
