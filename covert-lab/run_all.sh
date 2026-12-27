#!/usr/bin/env bash
# Runs every experiment once and records each one to its own pcap file in ./pcaps
# (normal traffic + 3 channels x 2 speeds = 7 pcaps, about 25 minutes in total).
#
# Run on the INSIDER VM, inside this folder, while receiver.py is running on the receiver:
#     sudo bash run_all.sh <receiver-ip> [network-interface]
set -u
R="${1:?usage: sudo bash run_all.sh <receiver-ip> [network-interface]}"
IFACE="${2:-eth0}"
mkdir -p pcaps results
[ -f secret.csv ] || python3 make_secret.py

record() {   # record <name> <command...>
  local name="$1"; shift
  echo "=== $name  (started $(date +%H:%M:%S)) ==="
  tcpdump -i "$IFACE" -w "pcaps/$name.pcap" host "$R" >/dev/null 2>&1 &
  local td=$!
  sleep 2
  "$@" || echo "!!! $name failed - see the error above"
  sleep 2
  kill "$td"
  wait "$td" 2>/dev/null
}

record normal python3 normal_traffic.py --receiver "$R"
for ch in dns icmp http; do
  for prof in fast slow; do
    record "$ch-$prof" python3 exfil.py --channel "$ch" --profile "$prof" --receiver "$R" --file secret.csv
  done
done

echo
echo "All done ($(date +%H:%M:%S)). pcaps are in ./pcaps, sender results in ./results/runs.csv"
echo "Next: sudo python3 replay.py --home <insider-ip>   and   python3 detector.py --home <insider-ip> pcaps/*.pcap"
