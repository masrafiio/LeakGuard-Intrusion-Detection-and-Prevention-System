# Covert exfiltration lab (CSE496 final project)

This is the short list of the scripts. The full documentation (setup, attack, detectors, router, results, limits) is in the
project folder: `README.md` and `docs/`.

Two Kali VMs on the same network:

- insider (has the secret file, Suricata, records pcaps)
- receiver (the "attacker's server")

| File | Runs on | What it does |
|---|---|---|
| `receiver.py` | receiver | Listens on DNS, HTTP and ICMP, rebuilds smuggled files, logs SHA-256 to `received/log.csv` |
| `make_secret.py` | insider | Creates the fake secret `secret.csv` (about 10 KB of made-up student records) |
| `exfil.py` | insider | Smuggles the file over `dns`, `icmp` or `http`, `fast` or `slow`; logs to `results/runs.csv` |
| `normal_traffic.py` | insider | Normal DNS, ping and web traffic (for the false-alarm rate) |
| `run_all.sh` | insider | Runs normal traffic + 3 channels × 2 speeds, one pcap each (about 25 min) |
| `run_stealth.sh` | insider | Extra run: DNS paced below detector v2's burst threshold (about 9 min) |
| `replay.py` | insider | Replays the pcaps through Suricata (ET Open), giving `results/suricata_summary.csv` |
| `detector.py` | insider | The project's own rule-based detector (v1; v2 with `--dns-burst`) |
| `sensitivity.py` | insider | Re-runs the detector with different thresholds, giving `results/sensitivity.csv` |
| `ai_detector.py` | insider | AI detector v3: Local Outlier Factor trained on normal traffic only + a 4 KB-per-destination leak budget, giving `results/ai/` (needs `python3-sklearn`) |
| `export_model.py` | insider | Trains the AI model on the normal pcaps and saves it as `model.json` for the router |
| `router_guard.py` | router | LeakGuard: the AI detector running live in plain Python, with a per-destination (4 KB) and a per-device (16 KB) leak budget; reads the whole web request and the whole DNS question; `--block` cuts the device off with nftables and limits uploads |
| `router_attack.py` | insider | Runs one theft through the router and measures how many bytes get out before the block (no root needed); `--carrier` hides the data in another part of the web request or DNS question |
| `run_router_lab.py` | Windows PC | Runs a list of thefts through the router over SSH, each with a fresh LeakGuard, giving `results/router/` |
| `normal_router.sh` | insider | Innocent traffic (30 real websites, pings, plain web pages) to check that the router does not block a normal user |
| `normal_web.sh` | insider | Ordinary web traffic without HTTPS (software updates, small websites, searches): `learn` for the web address model, `test` for the test |
| `run_router_extra.py` | Windows PC | Runs `normal_router.sh`, `normal_web.sh`, a long ping, or the real tunnel tool iodine through the router with LeakGuard on |
| `make_router_results.py` | any | Builds `results/router/router_table.csv` and the figures `fig_router_leak`, `fig_router_web` and `fig_router_dns` |
| `test_router_guard.py` | insider | Checks that `router_guard.py` gives the same answers as `ai_detector.py`, that the ping rule cannot be abused, and that the complete LeakGuard catches every recorded theft |
| `test_blind_spots.py` | any | Plays 34 tricks that LeakGuard must catch and shows what it cannot see, with made-up packets (nothing is sent over the network) |
| `make_results.py` | insider | Collects all results into tables and draws figures into `results/figures/` |
| `analyze_all.sh` | insider | Runs replay, detector v1 and v2, sensitivity, the AI detector and figures, then backs up to the shared folder |

## Order

1. Receiver: `sudo python3 receiver.py` (leave it running)
2. Insider: `sudo bash run_all.sh <receiver-ip> <interface>`
3. Insider: `sudo bash run_stealth.sh <receiver-ip> <interface>`
4. Insider: `sudo bash analyze_all.sh <insider-ip> <receiver-ip>`

The real-browsing capture (`pcaps/normal-real.pcap`) is recorded by hand with
`tcpdump -i eth0 -w pcaps/normal-real.pcap 'udp port 53 or icmp or tcp port 80'`
while browsing for 10 minutes or more. The one used here is 21.5 minutes long.

Everything stays inside the two lab VMs. The "secret" is fake data.

## Router lab

```
insider 10.10.10.10  ->  OpenWrt router (10.10.10.2 | NAT side by DHCP)  ->  receiver 192.168.160.131
```

1. Receiver: `sudo python3 receiver.py` (leave it running)
2. Insider: `python3 export_model.py --home 192.168.160.130`, then copy `model.json` and `router_guard.py` to `/root/leakguard/` on the router
3. Windows PC: `python run_router_lab.py --key <ssh key> dns:fast icmp:fast http:fast dns:slow:10 http:fast:address http:fast:upload`
4. Windows PC: `python run_router_extra.py --key <ssh key> normal`, then the same with `ping`, `web` and `iodine`
5. `python make_router_results.py`

To run LeakGuard by hand on the router:
`python3 router_guard.py --iface br-lan --lan 10.10.10.0/24 --block`
