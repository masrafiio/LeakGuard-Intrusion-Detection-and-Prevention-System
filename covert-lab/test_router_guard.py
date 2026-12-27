#!/usr/bin/env python3
"""Checks that router_guard.py (plain Python) gives the same answers as ai_detector.py (scikit-learn).

    python3 export_model.py --home 192.168.160.130
    python3 test_router_guard.py --home 192.168.160.130

One difference is allowed: the router does not count the time inside an ordinary Linux ping.
The second part checks that a thief cannot abuse that rule.
The third part plays the recordings again with the check of the whole web request, which only the
router has: every theft must still be caught, and normal traffic must raise no alert.
"""
import argparse
import glob
import json
import os
import random
import socket
import struct
import time

import ai_detector as ai
import router_guard as rg


def same_content(mine, theirs):
    if mine.content == theirs.content:
        return True
    return mine.proto == "icmp" and mine.content == theirs.content[16:] == rg.PING_FILLER[16:len(theirs.content)]


def ping_frame(payload):
    icmp = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 0, 0, 64, 1, 0,
                     socket.inet_aton("10.10.10.10"), socket.inet_aton("9.9.9.9"))
    return b"\0" * 12 + b"\x08\x00" + ip + icmp


def ping_rule(model):
    """Plays made-up pings into the guard and compares the outcome with what the rule promises."""
    rnd, filler = random.Random(496), rg.PING_FILLER[16:56]
    clock = lambda t: struct.pack("<QQ", int(t), int(t % 1 * 1e6))
    cases = [       # name, pings per second, how the 56 bytes are made, must it be caught?
        ("ordinary ping for 2 hours", 1, lambda t: clock(t + rnd.uniform(-.002, .002)) + filler, False),
        ("data in the whole time field", 1, lambda t: rnd.randbytes(16) + filler, True),
        ("data in the microseconds", 1, lambda t: struct.pack("<QQ", int(t), rnd.randrange(10 ** 6)) + filler, True),
        ("data in the filler", 1, lambda t: clock(t) + rnd.randbytes(40), True),
        ("tiny clock shifts, 20 pings per second", 20, lambda t: clock(t + rnd.uniform(0, .04)) + filler, True),
        ("tiny clock shifts, 1 ping per second", 1, lambda t: clock(t + rnd.uniform(0, .04)) + filler, False),
    ]
    wrong = 0
    print("\nping rule")
    for name, speed, make, must_catch in cases:
        extractor, guard = rg.Extractor("10.10.10.0/24", model["window"]), rg.Guard(model, 4096, 16384)
        start, alert = 1.8e9, None
        for i in range(7200 * speed if not must_catch else 3000):
            t = start + i / speed
            if guard.check(extractor.event(ping_frame(make(t)), t), t)[2]:
                alert = t - start
                break
        ok = (alert is not None) == must_catch
        wrong += not ok
        print(f"  {name:<40} {'alert after %.0f s' % alert if alert is not None else 'no alert':<20} {'ok' if ok else 'WRONG'}")
    print("  (the last case is a known limit: about 2 bytes per ping could hide in such shifts)")
    return wrong


def web_rule(model, paths, home):
    """The complete LeakGuard, as it runs live, on every recording."""
    wrong = 0
    print("\nwith the whole web request checked")
    for path in paths:
        name = os.path.splitext(os.path.basename(path))[0]
        extractor = rg.Extractor(home + "/32", model["window"])
        guard, first, alerts, web = rg.Guard(model, ai.BUDGET, 16384), None, [], 0
        for frame, t in rg.read_pcap(path):
            if first is None and frame[12:14] == b"\x08\x00":
                first = t
            for e in extractor.events(frame, t):
                web += e.proto == "web"
                alerts += [round(t - first, 3) for _ in guard.check(e, t)[2]]
        most = max([size for (_, dest), size in guard.dest.total.items() if dest.endswith("http")], default=0)
        ok = bool(alerts) != name.startswith("normal")
        wrong += not ok
        print(f"  {name:<12} {web:>5} web events, most counted for one web server {most:>6} B, "
              f"{'first alert %s s' % alerts[0] if alerts else 'no alert':<22} {'ok' if ok else 'WRONG'}")
    return wrong


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--home", required=True)
    args = ap.parse_args()
    with open("model.json") as f:
        model = json.load(f)

    paths = sorted(glob.glob("pcaps/*.pcap"))
    events = {os.path.splitext(os.path.basename(p))[0]: ai.extract(p, args.home, 60) for p in paths}
    normal = [e for n, evs in events.items() if n.startswith("normal") for e in evs]
    sk = {p: ai.Model("lof").fit([e.features for e in normal if e.proto == p], p) for p in ai.PROTOCOLS}

    problems = 0
    print(f"{'pcap':<12} {'events':>7} {'same data':>10} {'max score diff':>15} {'same verdicts':>14} "
          f"{'sklearn alert':>14} {'router alert':>13} {'ms/event':>9}")
    for path in paths:
        name = os.path.splitext(os.path.basename(path))[0]
        extractor = rg.Extractor(args.home + "/32", model["window"])
        guard = rg.Guard(model, ai.BUDGET, 16384)
        mine, first, alert, busy = [], None, "", 0.0
        for frame, t in rg.read_pcap(path):
            if first is None and frame[12:14] == b"\x08\x00":     # same start as ai_detector.py
                first = t
            start = time.perf_counter()
            e = extractor.event(frame, t)
            if e is not None:
                score, unusual, alerts = guard.check(e, t)
                mine.append((e, score, unusual))
                if alert == "" and any(a["budget"] == "destination" for a in alerts):
                    alert = round(t - first, 3)
            busy += time.perf_counter() - start

        theirs = events[name]
        same = len(mine) == len(theirs) and all(
            (m[0].proto, m[0].item, m[0].dest) == (e.proto, e.item, e.dest) and same_content(m[0], e)
            and all(abs(a - b) < 1e-9 for a, b in zip(m[0].features, e.features)) for m, e in zip(mine, theirs))
        scores = [sk[e.proto].score([e.features])[0] for e in theirs]
        flags = [bool(s > sk[e.proto].threshold) for s, e in zip(scores, theirs)]
        diff = max((abs(m[1] - s) / max(1.0, abs(s)) for m, s in zip(mine, scores)), default=0.0)
        verdicts = [m[2] for m in mine] == flags
        _, sk_alerts = ai.leak_budget(theirs, flags, ai.BUDGET)
        sk_alert = next((e.time for e, a in zip(theirs, sk_alerts) if a), "")
        ok = same and verdicts and sk_alert == alert
        problems += not ok
        print(f"{name:<12} {len(theirs):>7} {str(same):>10} {diff:>15.2e} {str(verdicts):>14} "
              f"{str(sk_alert):>14} {str(alert):>13} {1000 * busy / max(1, len(mine)):>9.2f}{'' if ok else '   <-- DIFFERENT'}")
    problems += ping_rule(model)
    problems += web_rule(model, paths, args.home)
    print("\nPASS: the router version gives the same answers" if not problems else f"\nFAIL: {problems} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
