#!/usr/bin/env python3
"""Runs thefts through the router, one after another, each with a freshly started LeakGuard.

Runs on the Windows PC (not in a VM). It only uses SSH: it starts router_guard.py --block on the
router, runs router_attack.py on the insider, then stops the guard and collects the results.
receiver.py must be running on the receiver.

    python run_router_lab.py --key C:/Users/<you>/.ssh/kali_lab dns:fast icmp:slow dns:slow:10

Each run is channel:profile, channel:profile:domains or channel:profile:carrier (for dns: bytes or behind,
for http: address, header, form or upload, see router_attack.py). Saves to results/router/:
  <run>_guard.txt   what the router printed (alerts, CPU, memory)
  <run>_events.csv  every event the router scored
  router_runs.csv   one line per run: bytes leaked before the block, time to block, CPU, memory
"""
import argparse
import csv
import json
import os
import re
import subprocess
import time

ROUTER, INSIDER, RECEIVER = "root@10.10.10.2", "pugpugi@10.10.10.10", "192.168.160.131"
START = ("cd /root/leakguard && nft delete table inet leakguard 2>/dev/null; rm -f /tmp/guard.*; "
         "python3 -I router_guard.py --iface br-lan --lan 10.10.10.10/32 --block --log /tmp/guard.csv "
         "</dev/null >/tmp/guard.txt 2>&1 & echo $! >/tmp/guard.pid; "
         "for i in 1 2 3 4 5 6 7 8 9 10; do grep -q watching /tmp/guard.txt 2>/dev/null && break; sleep 1; done; cat /tmp/guard.txt")
STOP = ("kill $(cat /tmp/guard.pid); sleep 1; cat /tmp/guard.txt; echo ===NFT; "
        "nft list chain inet leakguard forward | grep counter; nft delete table inet leakguard; echo ===CSV; cat /tmp/guard.csv")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--key", required=True)
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--file", help="other secret file on the insider (its name is added to the run name)")
    ap.add_argument("--guard-dir", default="/root/leakguard", help="folder of LeakGuard on the router")
    ap.add_argument("--out", default="results/router")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    def ssh(host, command, timeout):
        cmd = ["ssh", "-i", args.key, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=8",
               "-o", "ServerAliveInterval=15", host, command]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)

    for spec in args.runs:
        channel, profile, *rest = spec.split(":")
        domains = int(rest[0]) if rest and rest[0].isdigit() else 1
        carrier = rest[0] if rest and not rest[0].isdigit() else ""
        for n in range(1, args.repeat + 1):
            run = f"{channel}-{profile}" + (f"-{domains}domains" if domains > 1 else "") \
                + (f"-{carrier}" if carrier else "") \
                + (f"-{os.path.splitext(args.file)[0]}" if args.file else "") + (f"-r{n}" if n > 1 else "")
            started = ssh(ROUTER, START.replace("/root/leakguard", args.guard_dir), 40)
            if "watching" not in started.stdout:
                raise SystemExit(f"the guard did not start: {started.stdout} {started.stderr}")
            secret = args.file or ("secret-small.csv" if profile == "stealth" else "secret.csv")
            attack = ssh(INSIDER, f"cd ~/covert-lab && python3 router_attack.py --channel {channel} --profile {profile} "
                                  f"--domains {domains} {'--carrier ' + carrier if carrier else ''} --run {run} --receiver {RECEIVER} --file {secret} "
                                  f"--results /tmp/one_run.csv; cat /tmp/one_run.csv; rm -f /tmp/one_run.csv", 1500)
            text, _, tail = ssh(ROUTER, STOP, 40).stdout.partition("===NFT")
            counter, _, events = tail.partition("===CSV\n")
            with open(f"{args.out}/{run}_guard.txt", "w") as f:
                f.write(text)
            with open(f"{args.out}/{run}_events.csv", "w", newline="") as f:
                f.write(events)
            lines = attack.stdout.strip().splitlines()
            if attack.returncode or len(lines) < 2 or not lines[-2].startswith("run,"):
                raise SystemExit(f"{run} failed: {attack.stdout} {attack.stderr}")
            row = dict(zip(lines[-2].split(","), lines[-1].split(",")))
            alerts = [json.loads(line[6:]) for line in text.splitlines() if line.startswith("ALERT ")]
            first = alerts[0] if alerts else {}
            cpu = re.search(r"cpu ([\d.]+) s, memory (\d+) MB", text)
            dropped = re.findall(r"counter packets (\d+)", counter)
            row.update(blocked=int(bool(alerts)), budget=first.get("budget", ""),
                       seconds_to_block=first.get("seconds_since_first_unusual", ""),
                       counted_bytes=first.get("counted_bytes", ""),
                       packet_to_block_ms=first.get("packet_to_block_ms", ""), packets_dropped=sum(map(int, dropped)),
                       router_cpu_s=cpu[1] if cpu else "", router_memory_mb=cpu[2] if cpu else "",
                       time=time.strftime("%Y-%m-%d %H:%M:%S"))
            path = f"{args.out}/router_runs.csv"
            new = not os.path.exists(path)
            with open(path, "a", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=row)
                if new:
                    writer.writeheader()
                writer.writerow(row)
            print(f"{run:<22} {row['outcome']:<9} leaked {row['bytes_leaked']:>5} of {row['bytes']} B "
                  f"({row['percent_leaked']}%)  blocked after {row['seconds_to_block'] or '-'} s by {row['budget'] or '-'} budget "
                  f"(+{row['packet_to_block_ms']} ms)  "
                  f"dropped {row['packets_dropped']}  cpu {row['router_cpu_s']} s  mem {row['router_memory_mb']} MB", flush=True)


if __name__ == "__main__":
    main()
