# 9. Script and file reference

Previous: [Limitations](08-limitations.md) | [Main page](../README.md) | Next: [Troubleshooting](10-troubleshooting.md)

All scripts are in `covert-lab/`. `python3 <script> --help` prints the options too, except for
`receiver.py`, which has no options and starts right away.

## Scripts at a glance

| Script | Runs on | Needs root | Does |
|---|---|---|---|
| `make_secret.py` | insider | no | Creates the fake secret file |
| `receiver.py` | receiver | yes | Listens on DNS, web and ping, and rebuilds the files |
| `exfil.py` | insider | yes | Sends a file through one channel |
| `normal_traffic.py` | insider | no, but `run_all.sh` runs it as root | Makes ordinary DNS, ping and web traffic |
| `run_all.sh` | insider | yes | Records normal traffic and 6 attack runs |
| `run_stealth.sh` | insider | yes | Records the stealth run |
| `replay.py` | insider | yes | Plays the recordings through Suricata |
| `detector.py` | insider | no | Detectors v1 and v2 |
| `sensitivity.py` | insider | no | Repeats v1 and v2 with other limits |
| `ai_detector.py` | insider | no | Detector v3 |
| `make_results.py` | insider | no | Main tables and figures |
| `analyze_all.sh` | insider | yes | Runs the six analysis steps and copies the results to the shared folder |
| `export_model.py` | insider | no | Saves the trained model as `model.json` |
| `router_guard.py` | router | yes for live use | LeakGuard |
| `test_router_guard.py` | insider | no | Checks LeakGuard against `ai_detector.py`, the ping rule, and the complete LeakGuard on all recordings |
| `test_blind_spots.py` | anywhere | no | Plays 34 tricks that LeakGuard must catch, and shows what it cannot see |
| `router_attack.py` | insider | no | One theft through the router, counting what got out |
| `normal_router.sh` | insider | no | Ordinary traffic through the router |
| `normal_web.sh` | insider | no | Ordinary web traffic without HTTPS: `learn` for the model, `test` for the test |
| `run_router_lab.py` | Windows PC | no | A list of thefts through the router |
| `run_router_extra.py` | Windows PC | no, but the iodine test needs `sudo` on both Kali machines | Normal traffic, ping, web and iodine tests |
| `make_router_results.py` | anywhere | no | Router table and figures |

`detector.py` is also used by `ai_detector.py` and `sensitivity.py`, `ai_detector.py` by `export_model.py` and
`test_router_guard.py`, `exfil.py` by `router_attack.py`, `run_router_lab.py` by `run_router_extra.py`, and `make_results.py` by
`make_router_results.py`. Keep them in the same folder.

## Options

### make_secret.py

| Option | Default | Meaning |
|---|---|---|
| `--out` | `secret.csv` | File to write |
| `--rows` | 150 | Number of students |
| `--seed` | 496 | The same seed gives the same file |

### exfil.py

| Option | Default | Meaning |
|---|---|---|
| `--channel` | required | `dns`, `icmp` or `http` |
| `--profile` | `fast` | `fast`, `slow` or `stealth` (DNS only) |
| `--receiver` | required | Address of the receiver |
| `--file` | `secret.csv` | File to send |
| `--run` | `<channel>-<profile>` | Name of the run |
| `--results` | `results/runs.csv` | Where the result line is added |

### router_attack.py

The options of `exfil.py`, with `--profile` required, `--results` set to `results/router_runs.csv`, and:

| Option | Default | Meaning |
|---|---|---|
| `--domains` | 1 | DNS only: spread the chunks over this many domains |
| `--carrier` | as in `exfil.py` | Where the data is hidden. Web: `cookie`, `address`, `header`, `form` or `upload`. DNS: `name`, `bytes` or `behind` |

### normal_traffic.py

| Option | Default | Meaning |
|---|---|---|
| `--receiver` | required | Address of the receiver |
| `--rounds` | 3 | One round is 30 lookups, 10 pings and 15 web requests |

### replay.py

| Option | Default | Meaning |
|---|---|---|
| `--home` | required | Address of the insider in the recording |
| `--receiver` | required | Address of the receiver |
| `--rules` | `/var/lib/suricata/rules/suricata.rules` | Rule file |
| files | `pcaps/*.pcap` | Recordings to read |

### detector.py

| Option | Default | Meaning |
|---|---|---|
| `--home` | required | Address of the insider in the recording |
| `--dns-burst` | off | Turns v1 into v2 |
| `--window` | 60 | Length of the time window in seconds |
| `--dns-label-len` | 40 | Limit for `dns_long_label` |
| `--dns-entropy` | 3.5 | Limit for `dns_random_label` |
| `--dns-unique` | 20 | Limit for `dns_many_names` and `dns_odd_burst` |
| `--http-churn` | 10 | Limit for `http_cookie_churn` |
| `--cookie-len` | 40 | Shortest cookie checked by `http_random_cookie` |
| `--cookie-entropy` | 4.5 | Limit for `http_random_cookie` |
| `--out` | `results` | Folder for the results |

### ai_detector.py

| Option | Default | Meaning |
|---|---|---|
| `--home` | required | Address of the insider in the recording |
| `--window` | 60 | Window for the counting measurements, in seconds |
| `--seed` | 0 | Random seed for the Isolation Forest comparison |
| `--out` | `results/ai` | Folder for the results |

It needs at least one recording whose name starts with `normal`. The budget (4,096 B) and its window (24 hours) are constants at the top of
the script.

`sensitivity.py`, `export_model.py` and `test_router_guard.py` also take `--home`. `export_model.py` adds:

| Option | Default | Meaning |
|---|---|---|
| `--web` | `pcaps/web/learn.pcap` | Recording of `normal_web.sh learn` |
| `--web-home` | `10.10.10.10` | Address of the insider in that recording |
| `--window` | 60 | Window for the counting measurements, in seconds |
| `--out` | `model.json` | File to write |

### router_guard.py

| Option | Default | Meaning |
|---|---|---|
| `--iface` | | Watch this network card live (`br-lan` on OpenWrt) |
| `--pcap` | | Read a recording. Use this or `--iface` |
| `--lan` | required | Devices to watch, for example `10.10.10.0/24` |
| `--model` | `model.json` | Trained model |
| `--dest-budget` | 4096 | Bytes per device and destination in 24 h |
| `--device-budget` | 16384 | Bytes per device in 24 h |
| `--block` | off | Block a device after an alert. Live only |
| `--block-seconds` | 3600 | Length of a block |
| `--log` | | Write every event to this CSV file |

### run_router_lab.py and run_router_extra.py

| Option | Default | Script | Meaning |
|---|---|---|---|
| runs | required | lab | `channel:profile`, `channel:profile:domains` or `channel:profile:carrier` |
| test | required | extra | `normal`, `ping`, `web` or `iodine` |
| `--key` | required | both | Private SSH key |
| `--repeat` | 1 (lab), 3 (extra) | both | How often each run is done. In `extra` only for iodine |
| `--file` | | lab | Another secret file on the insider |
| `--guard-dir` | `/root/leakguard` | lab | Folder of LeakGuard on the router, to test another version. In Git Bash set `MSYS_NO_PATHCONV=1` first |
| `--pings` | 480 | extra | Length of the ping test |
| `--modes` | `dns raw` | extra | iodine modes to test |
| `--seconds` | 25 | extra | Longest time for one iodine transfer |
| `--out` | `results/router` | both | Folder for the results |

## Result files

The scripts write these to `covert-lab/results/`. They are not in this repository.

| File | Written by | One line is |
|---|---|---|
| `runs.csv` | `exfil.py` | One sent file: size, chunks, time, speed, hash |
| `smoke.csv` | `exfil.py` | The three test runs before the real ones |
| `suricata_summary.csv` | `replay.py` | One recording: alerts, checksum alerts, verdict |
| `v1/`, `v2/`, `ai/` `detector_summary.csv` | the detectors | One recording: events and flagged events per channel, first alert, verdict |
| `v1/`, `v2/`, `ai/` `detector_events.csv` | the detectors | One event with its measurements. **Holds real website names** |
| `real/` | `detector.py` | The first look at the real browsing with v1. **Holds real website names** |
| `sensitivity.csv` | `sensitivity.py` | One tried setting |
| `ai/model_comparison.csv` | `ai_detector.py` | One recording and model (LOF or Isolation Forest) |
| `ai/budget_sweep.csv` | `ai_detector.py` | One budget size |
| `main_results.csv` | `make_results.py` | One attack run with all detectors side by side |
| `false_alarms.csv` | `make_results.py` | One detector on one kind of normal traffic |
| `figures/` | `make_results.py`, `make_router_results.py` | Figures as PNG and PDF |
| `router/router_runs.csv` | `run_router_lab.py` | One attack through the router |
| `router/router_table.csv` | `make_router_results.py` | One kind of attack, with medians |
| `router/iodine_runs.csv` | `run_router_extra.py` | One iodine transfer |
| `router/<run>_guard.txt` | the runner scripts | What LeakGuard printed |
| `router/<run>_events.csv` | `router_guard.py --log` | One event scored by LeakGuard |
| `router/blind_spots.txt` | `test_blind_spots.py` | What LeakGuard catches and what it cannot see |
| `router/normal_*`, `ping_*`, `web_*` | `run_router_extra.py` | The three tests with normal traffic |
| `router/dig_test.txt` | by hand | How many `dig` lookups raise an alert |
| `router/before-fix/` | | Runs of the first version, with the iodine hole |
| `router/before-ping-fix/` | | Runs before the ping rule |
| `router/before-web-fix/` | | Runs of the version that read only cookies, with its script and model. `web-gap/` shows the four other places going out unseen |
| `router/before-dns-fix/` | | DNS and normal runs of the version that read only DNS names, with its script and model. `dns-gap/` shows the two other places going out unseen |
| `router/before-upload-limit/` | | Web runs before the firewall had its own upload limit. `stopped-retest/` is a retest we broke off |
| `*_output.txt`, `run_log.txt` | | Printed output, kept as evidence |

`results/detector_events.csv`, `detector_summary.csv` and `detector_output.txt` directly in `results/` are from the first detector run, before
v1 and v2 were separated. Use the ones in `v1/` and `v2/`.

### Columns that need an explanation

| Column | File | Meaning |
|---|---|---|
| `throughput_Bps` | `runs.csv` | File bytes per second, not counting the longer text in the packets |
| `exfil_specific_alerts` | `suricata_summary.csv` | Alerts left after the three checks in [The detectors](04-detectors.md#suricata-the-baseline) |
| `leak_before_alert_bytes` | `ai/detector_summary.csv` | Estimate: file size x (alert time / length of the run) |
| `largest_budget_used_bytes` | `ai/detector_summary.csv` | The fullest destination budget in that recording |
| `lof_score` | event files | Above 1.5 is unusual. Very large values are normal for attacks, because our normal events are nearly identical |
| `chunks_delivered`, `bytes_leaked` | `router_runs.csv` | Chunks that got an answer, and the file bytes in them |
| `outcome` | `router_runs.csv` | `cut off` or `finished`. A run can be cut off just after the last piece, so use `bytes_leaked` to see if the whole file got out |
| `counted_bytes` | `router_runs.csv` | What the budget held at the alert. Longer than the file bytes |
| `carrier` | `router_runs.csv` | Where the data was hidden. The older ping rows say `cookie`, which has no meaning there |
| `packets_dropped` | `router_runs.csv` | Packets the firewall dropped, by the block or by the upload limit |
| `mode_really_used` | `iodine_runs.csv` | The mode iodine ended up in, read from its own output |

## Recordings

The scripts write these to `covert-lab/pcaps/`. Ours were recorded on 22 December 2026 and are not in this repository.

| File | Packets | Length |
|---|---|---|
| `normal.pcap` | 702 | 128 s |
| `normal-real.pcap` (**private**) | 724 | 1,291 s |
| `dns-fast.pcap` | 574 | 0.2 s |
| `dns-slow.pcap` | 1,430 | 671 s |
| `dns-stealth.pcap` | 334 | 514 s |
| `icmp-fast.pcap` | 26 | 0.4 s |
| `icmp-slow.pcap` | 438 | 217 s |
| `http-fast.pcap` | 190 | 0.03 s |
| `http-slow.pcap` | 1,689 | 157 s |
