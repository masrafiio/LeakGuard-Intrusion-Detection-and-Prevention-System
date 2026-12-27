#!/usr/bin/env python3
"""Replays every recorded pcap through Suricata (offline, free ET Open rules) and
summarises which alerts fired. This is the baseline the detector is compared against.

An alert only counts as detecting the exfiltration if
  1. it is on traffic between the insider (--home) and the receiver (--receiver), so background
     traffic such as either machine renewing its DHCP lease is not counted,
  2. it is not a checksum alert (those come from capturing on the sending host before the
     network card fills in checksums), and
  3. the same signature does not also fire on the normal-traffic pcap (then it is not
     specific to the exfiltration).

Run on the INSIDER VM (Suricata installed there):
    sudo python3 replay.py --home 192.168.160.130 --receiver 192.168.160.131

Writes results/suricata_summary.csv; full Suricata logs go to suricata_out/<pcap>/.
"""
import argparse
import collections
import csv
import glob
import json
import os
import shutil
import subprocess

RULES = "/var/lib/suricata/rules/suricata.rules"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--home", required=True, help="IP of the insider (treated as the company network)")
    ap.add_argument("--receiver", required=True, help="IP of the receiver (only alerts involving it count)")
    ap.add_argument("--rules", default=RULES)
    ap.add_argument("pcaps", nargs="*", help="default: pcaps/*.pcap")
    args = ap.parse_args()

    pcaps = args.pcaps or sorted(glob.glob("pcaps/*.pcap"))
    if not pcaps:
        raise SystemExit("no pcaps found - run run_all.sh first")
    if not os.path.exists(args.rules):
        raise SystemExit(f"rules not found at {args.rules} - run: sudo suricata-update")
    os.makedirs("results", exist_ok=True)

    alerts = {}     # pcap name -> list of (signature, involves_receiver)
    for pcap in pcaps:
        name = os.path.splitext(os.path.basename(pcap))[0]
        out = os.path.join("suricata_out", name)
        shutil.rmtree(out, ignore_errors=True)
        os.makedirs(out)
        cmd = ["suricata", "-r", pcap, "-S", args.rules, "-l", out, "-k", "none",
               "--set", f"vars.address-groups.HOME_NET=[{args.home}/32]"]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            print(proc.stdout[-1500:], proc.stderr[-1500:])
            raise SystemExit(f"suricata failed on {pcap}")

        alerts[name] = []
        eve = os.path.join(out, "eve.json")
        if os.path.exists(eve):
            with open(eve) as f:
                for line in f:
                    event = json.loads(line)
                    if event.get("event_type") == "alert":
                        involves = {event.get("src_ip"), event.get("dest_ip")} == {args.home, args.receiver}
                        alerts[name].append((event["alert"]["signature"], involves))

    def is_artifact(signature):
        return "invalid checksum" in signature.lower()

    # signatures that also fire on normal traffic are not specific to the exfiltration
    baseline = {sig for name, found in alerts.items() if name.startswith("normal")
                for sig, _ in found if not is_artifact(sig)}

    rows = []
    for name, found in alerts.items():
        all_sigs = collections.Counter(sig for sig, _ in found)
        artifacts = sum(n for sig, n in all_sigs.items() if is_artifact(sig))
        if name.startswith("normal"):
            specific = collections.Counter(sig for sig, involves in found if involves and not is_artifact(sig))
        else:
            specific = collections.Counter(sig for sig, involves in found
                                           if involves and not is_artifact(sig) and sig not in baseline)
        if name.startswith("normal"):
            verdict = f"{sum(specific.values())} alerts on normal traffic"
        else:
            verdict = "DETECTED" if specific else "missed"
        rows.append({
            "pcap": name,
            "alerts_total": len(found),
            "checksum_artifacts": artifacts,
            "exfil_specific_alerts": sum(specific.values()),
            "verdict": verdict,
            "exfil_specific_signatures": " | ".join(f"{s} (x{n})" for s, n in specific.most_common()),
            "all_signatures": " | ".join(f"{s} (x{n})" for s, n in all_sigs.most_common()),
        })
        print(f"{name:<12} total {len(found):>5}   checksum artifacts {artifacts:>5}   "
              f"exfil-specific {sum(specific.values()):>4}   -> {verdict}")
        for signature, count in specific.most_common(5):
            print(f"      {count:>5}  {signature}")

    print("\nsignatures ignored because they also fire on normal traffic:")
    for signature in sorted(baseline) or ["(none)"]:
        print(f"      {signature}")

    with open("results/suricata_summary.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)
    print("\nsaved results/suricata_summary.csv")


if __name__ == "__main__":
    main()
