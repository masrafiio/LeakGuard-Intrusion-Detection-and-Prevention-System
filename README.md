# LeakGuard: Intrusion Detection and Prevention System

Final project for CSE496 Ethical Hacking, BRAC University.

The project asks one question: **can a file be stolen by hiding it inside traffic that networks normally let through, and who notices?**

We hid a fake student-records file inside DNS lookups, pings and web cookies, and sent it between two virtual
machines. We checked whether Suricata, a free intrusion detection system, noticed. Then we built three detectors of
our own and ran the best one live on a small router, where it cuts the thief off.

## Main results

| Question | Answer |
|---|---|
| Did the stolen file arrive complete? | Yes. All 13 recorded runs had 0 missing pieces and a matching SHA-256 hash |
| Did Suricata notice? | No. 0 of 7 kinds of theft, using the free ET Open rules with default settings |
| Detector v1 (fixed rules) | Caught 7 of 7, but wrongly flagged 10.6% of real browsing |
| Detector v2 (rules + burst) | No false alarms, but missed the slowest theft (6 of 7) |
| Detector v3 (AI + leak budget) | Caught 7 of 7 with no false alarms on our samples |
| LeakGuard (v3 live on a router) | Caught 83 of 83 attack runs made with our own tool. From a 1 MB file, at most 1.6% got out |
| Did it block normal traffic? | No wrong block in three tests: websites, a long ping, and software updates |
| Biggest weakness found | A 10 KB file sent at full speed is often gone before the block lands (16 of the 83 runs) |

This is a pilot study. The normal traffic sample is small and almost all attacks come from our own tool.
[Limitations](docs/08-limitations.md) has the full list.

## How it fits together

```
Part 1: record, then compare detectors on the same recordings

  insider (Kali)  ---- DNS / ping / web cookie ---->  receiver (Kali)
  holds the secret                                    plays the attacker's server
        |
        +--> pcap recordings --> Suricata, detector v1, v2, v3

Part 2: catch the thief live

  insider (Kali)  --->  OpenWrt router + LeakGuard  --->  receiver (Kali)
  10.10.10.10           10.10.10.2                        192.168.160.131
```

## Documentation

Read 1 to 5 in order to understand the project. Use the rest when you need it.

| # | Document | What is in it |
|---|---|---|
| 1 | [Overview](docs/01-overview.md) | The problem, the questions, the approach, what is new, ethics |
| 2 | [Lab setup](docs/02-lab-setup.md) | Machines, network, software, and how to build it all from nothing |
| 3 | [The attack](docs/03-attack.md) | How the file is hidden in each channel, message formats, speeds |
| 4 | [The detectors](docs/04-detectors.md) | Suricata, v1, v2 and the AI detector v3 |
| 5 | [LeakGuard on the router](docs/05-router-leakguard.md) | Live detection and blocking |
| 6 | [Running the experiments](docs/06-running-experiments.md) | Every command, in order, with how long it takes |
| 7 | [Results](docs/07-results.md) | All numbers and figures, and which file each one comes from |
| 8 | [Limitations](docs/08-limitations.md) | What the project does not prove and what gets past the detectors |
| 9 | [Script and file reference](docs/09-reference.md) | Every script, option and result column |
| 10 | [Troubleshooting](docs/10-troubleshooting.md) | Problems we met and how to fix them |
| 11 | [History and decisions](docs/11-history.md) | What was built when, what went wrong, why things are the way they are |
| 12 | [Glossary](docs/12-glossary.md) | Every technical word, A to Z, in plain language |

## Folders

```
Project/
  README.md          this page
  covert-lab/        all scripts, plus model.json (the trained AI model)
  docs/              the documentation above
    figures/         figures used in the results page
    screenshots/     evidence screenshots with the username visible
```

This folder is the backup copy of the scripts. The working copy is `D:\kalishare\covert-lab`, which both Kali machines
see as a shared folder. Only that copy and the insider VM hold the recordings (`pcaps/`) and the raw results
(`results/`). Edit there first, then copy the changes here.

## Quick start

To repeat the whole analysis on the existing recordings, on the insider VM (a few minutes, no attack is run):

```bash
cd ~/covert-lab
sudo bash analyze_all.sh 192.168.160.130 192.168.160.131
```

This overwrites `results/` on the insider **and** in the shared folder, so copy the old results away first. The old address 192.168.160.130 is correct here, because the recordings were
made before the insider moved behind the router. For everything else see
[Running the experiments](docs/06-running-experiments.md).

## Rules for using this project

- **Lab only.** The scripts copy data out of a network in secret. Use them only on machines you own. The "secret" file is
  made-up data.
- **Keep the browsing capture private.** `pcaps/normal-real.pcap` is a real person's browsing. The website names in it also
  appear in `results/real/`, `results/v1/`, `results/v2/` and `results/ai/` (the `detector_events.csv` files and
  `flagged_names.txt`). Do not upload or hand in those files. This folder does not contain any of them.

## Team

Built by Md. Masrafi Islam Rafi, Md. Mahathir Alam with Mahinul Islam.
