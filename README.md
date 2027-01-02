# LeakGuard

**An intrusion detection and prevention system that catches files being smuggled out through DNS, ping and web traffic, and cuts the sender off at the router.**

[![Tests](https://github.com/masrafiio/LeakGuard-Intrusion-Detection-and-Prevention-System/actions/workflows/tests.yml/badge.svg)](https://github.com/masrafiio/LeakGuard-Intrusion-Detection-and-Prevention-System/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.9+-3776AB?logo=python&logoColor=white)
![OpenWrt](https://img.shields.io/badge/OpenWrt-25.12-00B5E2?logo=openwrt&logoColor=white)
![nftables](https://img.shields.io/badge/firewall-nftables-4B5563)
![Router dependencies](https://img.shields.io/badge/router_dependencies-none-2E7D32)

Networks have to let some traffic out: DNS to find websites, ping to test connections, web requests to do any work at all. A thief inside the network can hide a file in that traffic, a technique known as a **covert channel**.

We built the theft, measured it, and then built the defence. The file left through all three channels without damage, and Suricata with its default free rules raised no alert about it. LeakGuard combines an anomaly model trained only on normal traffic with a daily limit on how much unusual data a device may send. It runs live on an OpenWrt router with 256 MB of memory.

Team project (three members) for CSE496 Ethical Hacking, BRAC University, December 2026.

<p align="center"><img src="docs/figures/fig_leak_budget.png" alt="Unusual bytes sent to one destination over time. Every theft crosses the 4 KB budget; normal traffic stays far below it" width="820"></p>
<p align="center"><em>Going slower does not help the thief. Every theft crosses the 4 KB budget, while normal traffic never came near it.</em></p>

## Results

**Offline, on the same recordings of 7 kinds of theft**

| Detector | Thefts caught | False alarms on real browsing (358 events) |
|---|---|---|
| Suricata, free ET Open rules, default settings | 0 of 7 | not compared |
| v1: fixed rules | 7 of 7 | 10.6% |
| v2: fixed rules + burst limit | 6 of 7 | 0% |
| **v3: Local Outlier Factor + leak budget** | **7 of 7** | **0%** |

**Live on the router, with blocking on**

| Measured | Result |
|---|---|
| Attack runs detected | 83 of 83, made with our own tool |
| Runs cut off before the whole file was out | 67 of 83. The other 16 were 10 KB files sent at full speed |
| Most that got out of a 1 MB file | 1.6% |
| Time from packet to block (median) | 2.5 ms for DNS, 3.8 ms for ping, 17.3 ms for web |
| Wrong blocks in the final normal-traffic tests | 0 in three tests: 30 websites, a long ping, software updates |
| Memory used on the router | 13 to 14 MB |

This is a pilot study: the sample of normal traffic is small, and almost all attacks come from our own tool. Against a public tunnel tool, iodine, LeakGuard held DNS mode to 0.2% of a 1 MB file, but the much faster raw mode still got 12 to 57% out. All numbers are in [Results](docs/07-results.md), and what gets past LeakGuard is in [Limitations](docs/08-limitations.md).

## Try it in ten seconds

You need Python 3.9 or newer and nothing else. The script feeds made-up packets to LeakGuard in memory, so nothing is sent over your network.

```bash
git clone https://github.com/masrafiio/LeakGuard-Intrusion-Detection-and-Prevention-System.git
cd LeakGuard-Intrusion-Detection-and-Prevention-System/covert-lab
python3 test_blind_spots.py
```

It plays 34 hiding tricks that LeakGuard must catch, then 10 known gaps, and prints how much got out before the first alert:

```
LeakGuard must catch these: data hidden in               result
  cookie                                                 alert after 3,600 B
  web address, 30 bytes at a time                        alert after 2,580 B
  DNS name                                               alert after 2,580 B
  dots in other places of a DNS name                     alert after 360 B
  ...
known gaps: data hidden in                               result
  web address, 6 bytes at a time                         NO ALERT, all 30,000 B got past
  ...
PASS
```

To run LeakGuard on a recording of your own (classic pcap format, no blocking):

```bash
python3 router_guard.py --pcap capture.pcap --lan 192.168.1.0/24
```

## How it works

```mermaid
flowchart LR
    A["DNS question, ping<br/>or web request"] --> B{"Unusual?<br/>(LOF model)"}
    B -- "no" --> Y["Not counted"]
    B -- "yes, and new" --> E["Add its bytes to<br/>two 24-hour budgets"]
    E --> H{"Over 4 KB per<br/>destination or 16 KB<br/>per device?"}
    H -- "no" --> Z["Keep watching"]
    H -- "yes" --> I["Alert, and nftables<br/>blocks the device<br/>for 1 hour"]
```

- **The model alone is not enough.** It marks 32% of real browsing events as unusual. Counting the unusual bytes, not the events, is what removes the false alarms.
- **Two budgets close two ways out.** The destination budget catches a slow thief. The device budget catches one who splits the file over many domains or channels.
- **Training and scoring are separate.** scikit-learn is too big for the router, so the model is trained in Kali and exported to `model.json`. The router scores it in plain Python and gives the same verdicts and alert times on all 9 recordings.
- **The firewall has its own upload limit.** A 1 MB upload is over before any program can react, so nftables itself lets only 4 KB of upload data through per device and web server in one minute.

### The lab

```mermaid
flowchart LR
    I["Insider (Kali)<br/>holds the secret file"] -- "DNS, ping, web" --> R["OpenWrt router<br/><b>LeakGuard</b>"]
    R -- "what gets through" --> V["Receiver (Kali)<br/>plays the attacker's server"]
    I -. "pcap recordings" .-> S["Suricata, v1, v2, v3<br/>compared offline"]
```

<p align="center"><img src="docs/screenshots/router_block.png" alt="Terminal: a 1 MB theft over DNS is cut off after 2,240 bytes, and the insider can no longer reach the receiver" width="760"></p>
<p align="center"><em>A 1 MB theft over DNS, cut off after 2,240 bytes. Afterwards the insider cannot even ping the receiver.</em></p>

## What we learned from attacking it

Each version was tested, broken and fixed. Results from before and after each fix are in the docs.

| What we tried | What happened | What changed |
|---|---|---|
| v1 on real browsing | 10.6% false alarms | v2 counts bursts of odd names |
| A DNS theft paced just under v2's limit | v2 missed it | v3 adds up 24 hours of unusual bytes |
| iodine in raw mode | 1 MB got out with no alert | Anything on port 53 that is not a DNS question counts in full |
| Data in the web address, headers, forms or uploads | No alert in 13 of 13 live runs | The whole web request is read |
| Data behind a DNS name or in non-text bytes | No alert in 8 of 8 live runs | The whole DNS question is read |
| A ping left running for 2 minutes | Wrongly blocked after 99 s | The clock inside an ordinary ping is not counted |

The gaps still open include IPv6, encrypted DNS, HTTPS, other ports, and very small pieces hidden in normal-looking web addresses.

## Documentation

| # | Document | What is in it |
|---|---|---|
| 1 | [Overview](docs/01-overview.md) | The problem, the questions, what is new, ethics, sources |
| 2 | [Lab setup](docs/02-lab-setup.md) | Machines, network and software, built from nothing |
| 3 | [The attack](docs/03-attack.md) | How the file is hidden in each channel |
| 4 | [The detectors](docs/04-detectors.md) | Suricata, v1, v2 and the anomaly detector v3 |
| 5 | [LeakGuard on the router](docs/05-router-leakguard.md) | Live detection and blocking |
| 6 | [Running the experiments](docs/06-running-experiments.md) | Every command, in order |
| 7 | [Results](docs/07-results.md) | All numbers and figures |
| 8 | [Limitations](docs/08-limitations.md) | What the project does not prove, and what gets past it |
| 9 | [Script reference](docs/09-reference.md) | Every script, option and result column |
| 10 | [Troubleshooting](docs/10-troubleshooting.md) | Problems we met and how to fix them |
| 11 | [History and decisions](docs/11-history.md) | What went wrong and why things are the way they are |
| 12 | [Glossary](docs/12-glossary.md) | Technical words in plain language |

## Project structure

```
covert-lab/
├── router_guard.py                    LeakGuard itself: live detection and blocking, standard library only
├── model.json                         the trained model, as numbers
├── ai_detector.py, export_model.py    detector v3, and its export for the router
├── detector.py, sensitivity.py        detectors v1 and v2, and the test of other limits
├── replay.py                          Suricata baseline
├── exfil.py, receiver.py              the theft and the attacker's server
├── router_attack.py, run_router_*.py  live experiments through the router
├── test_blind_spots.py                34 tricks it must catch and 10 known gaps, no lab needed
└── test_router_guard.py               same answers as scikit-learn (needs the recordings)
docs/                                  the twelve documents above, figures and screenshots
```

The full list is in the [script reference](docs/09-reference.md).

## Repeating the experiments

The full lab needs two Kali machines and an OpenWrt VM. Start with [Lab setup](docs/02-lab-setup.md), then follow [Running the experiments](docs/06-running-experiments.md). Besides Suricata, tcpdump and iodine, the offline detectors and figures need:

```bash
pip install -r requirements.txt
```

The recordings and raw result files are not in this repository. One recording is a group member's own browsing, and website names from it also appear in some result files.

## Responsible use

The scripts in `covert-lab/` copy data out of a network in secret. Use them only on machines and networks you own or have written permission to test. Every attack here ran between our own virtual machines, and the "secret" file is made-up data.

## Main sources

- V. Paxson et al., [Practical Comprehensive Bounds on Surreptitious Communication Over DNS](https://www.usenix.org/conference/usenixsecurity13/technical-sessions/presentation/paxson), USENIX Security 2013. Source of the 4 KB per day budget.
- M. Breunig et al., [LOF: Identifying Density-Based Local Outliers](https://doi.org/10.1145/335191.335388), ACM SIGMOD 2000.

The [overview](docs/01-overview.md#sources) lists the rest, and says what is new here and what is not.

## Team

This is a team project, built by Md. Masrafi Islam Rafi, Md. Mahathir Alam with Mahinul Islam.

**Main contribution of Md. Masrafi Islam Rafi:** setting up the OpenWrt router, implementing LeakGuard on it, setting its detection and blocking rules, and running the live tests.
