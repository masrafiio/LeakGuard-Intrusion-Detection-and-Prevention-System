# 7. Results

Previous: [Running the experiments](06-running-experiments.md) | [Main page](../README.md) | Next: [Limitations](08-limitations.md)

Part 1 was recorded on 22 December 2026 and Part 2 was measured on 25 and 26 December 2026. File names below are inside
`covert-lab/results/`, which the scripts create. The raw files are not in this repository.

## 1. Did the file arrive?

Yes. All 13 runs arrived with **0 missing chunks and a matching SHA-256 hash**. No message had to be sent twice.

Source: `runs.csv` (sender) and `received/log.csv` on the receiver. Picture: [receiver_log.png](screenshots/receiver_log.png).

## 2. What does hiding cost in speed?

| Run | Times run | Bytes per second | Time for 1 MB |
|---|---|---|---|
| HTTP fast | 3 | 324,314.7 | 3 seconds |
| DNS fast | 3 | 51,110.7 | 20 seconds |
| ICMP fast | 3 | 19,726.9 | 51 seconds |
| HTTP slow | 1 | 63.4 | 4.4 hours |
| ICMP slow | 1 | 45.9 | 6.1 hours |
| DNS slow | 1 | 14.8 | 18.8 hours |
| DNS stealth | 1 | 3.9 | 71.2 hours |

Going from fast to slow makes the theft between 430 and 5,100 times slower. Fast values are the average of 3 runs.

![Speed of each run](figures/fig_throughput.png)

Source: `main_results.csv`.

## 3. Who noticed?

| Run | Suricata | v1, alert after | v2, alert after | v3, alert after | v3: got out before the alert |
|---|---|---|---|---|---|
| DNS fast | missed | 0.001 s | 0.016 s | 0.043 s | 2,138 B |
| DNS slow | missed | 0.001 s | 20.474 s | 119.622 s | 1,773 B |
| DNS stealth | missed | 0.001 s | **missed** | 421.447 s | 1,623 B |
| ICMP fast | missed | 0.0 s | 0.0 s | 0.204 s | 4,057 B |
| ICMP slow | missed | 0.0 s | 0.0 s | 76.504 s | 3,509 B |
| HTTP fast | missed | 0.002 s | 0.002 s | 0.008 s | 2,651 B |
| HTTP slow | missed | 0.002 s | 0.002 s | 42.115 s | 2,672 B |
| **Caught** | **0 of 7** | **7 of 7** | **6 of 7** | **7 of 7** | |

"Got out before the alert" is an estimate: file size x (alert time / length of the run).

Suricata did raise alerts, but none about the theft. Most are checksum alerts caused by recording on the sending machine. The
rest also appear on normal traffic, such as "Python web server".

Source: `main_results.csv`, `suricata_summary.csv`. Picture: [comparison.png](screenshots/comparison.png).

## 4. Who accused innocent traffic?

| Normal traffic | Events | v1 | v2 | v3 |
|---|---|---|---|---|
| Lab traffic from our script (90 DNS, 30 ping, 45 web) | 165 | 0 | 0 | 0 |
| Real browsing (357 DNS, 1 web) | 358 | **38 (10.61%)** | 0 | 0 |

![False alarms per detector](figures/fig_false_alarms.png)

Source: `false_alarms.csv`.

## 5. Inside detector v3

**The model alone marks too much.** It calls 116 of 358 real events (32%) and 41 of 165 lab events (25%) unusual. The budget removes
these false alarms, because normal traffic never comes near the limit: the most any destination collected was 28 B in real browsing and
392 B in lab traffic, out of 4,096 B.

![Budget used over time](figures/fig_leak_budget.png)

**The size of the budget:**

| Budget | 512 B | 1 KB | 2 KB | **4 KB** | 8 KB | 16 KB |
|---|---|---|---|---|---|---|
| Runs caught | 7 | 7 | 7 | **7** | 6 | 2 |
| Stealth alert after | 55 s | 108 s | 212 s | **421 s** | missed | missed |
| False alerts on normal traffic | 0 | 0 | 0 | **0** | 0 | 0 |

**The other model.** Isolation Forest with the same budget caught 5 of 7. It missed both cookie thefts.

Source: `ai/budget_sweep.csv`, `ai/model_comparison.csv`. Picture: [ai_detector.png](screenshots/ai_detector.png).

## What happens with other limits

| Detector | Setting | Caught | False alarms, real browsing |
|---|---|---|---|
| v1 | entropy 3.0 | 7 of 7 | 11.17% |
| v1 | **entropy 3.5 (used)** | 7 of 7 | 10.61% |
| v1 | entropy 4.0 | 7 of 7 | 0% |
| v1 | entropy 4.5 | 6 of 7 | 0% |
| v2 | 5 odd names | 7 of 7 | 6.7% |
| v2 | 10 odd names | 7 of 7 | 0% |
| v2 | **20 odd names (used)** | 6 of 7 | 0% |
| v2 | 40 odd names | 6 of 7 | 0% |
| v2 | 80 odd names | 5 of 7 | 0% |
| v2 | window of 120 s, not 60 s | 7 of 7 | 0% |

Some settings look better than ours. We found them by trying them **on the test data**, so they are not a fair result. They show how
sensitive the detectors are and nothing more.

![Effect of other limits](figures/fig_sensitivity.png)

Source: `sensitivity.csv`.

## 6. Live on the router

### Attacks: 83 runs, 83 caught

All runs are from 26 December. The DNS runs were done with the final LeakGuard. The ping and web runs were done just before the last change,
which touches only DNS. "HTTP" in this table means data in a cookie, as in Part 1.

| Attack | Runs | File bytes that got out, median (range) | Share of the file | Limit that caught it | Alert after |
|---|---|---|---|---|---|
| DNS fast, 10 KB | 5 | 2,135 (2,135 to 2,240) | 21.5% | destination | 0.053 s |
| ICMP fast, 10 KB | 5 | 9,943 (all runs the same) | **100%** | destination | 0.003 s |
| HTTP fast, 10 KB | 5 | 9,943 (7,800 to 9,943) | **100%** | destination | 0.009 s |
| DNS slow, 10 KB | 1 | 1,770 | 17.8% | destination | 114.6 s |
| ICMP slow, 10 KB | 1 | 3,504 | 35.2% | destination | 74.3 s |
| HTTP slow, 10 KB | 1 | 2,640 | 26.6% | destination | 45.6 s |
| DNS stealth, 2 KB | 1 | 1,635 | 82.6% | destination | 434.0 s |
| DNS fast over 10 domains, 10 KB | 1 | 7,490 | 75.3% | **device** | 0.190 s |
| DNS slow over 10 domains, 10 KB | 1 | 5,370 | 54% | **device** | 349.8 s |
| DNS fast, 1 MB | 3 | 1,890 (1,855 to 1,960) | 0.2% | destination | 0.048 s |
| ICMP fast, 1 MB | 3 | 12,000 (12,000 to 13,000) | 1.2% | destination | 0.003 s |
| HTTP fast, 1 MB | 3 | 9,000 (7,800 to 13,200) | 0.9% | destination | 0.010 s |

![Bytes that got out before the block](figures/fig_router_leak.png)

The same file, hidden in other parts of a web request:

| Attack | Runs | File bytes that got out, median (range) | Share of the file | Limit that caught it | Alert after |
|---|---|---|---|---|---|
| Web address, 10 KB | 5 | 9,943 (all runs the same) | **100%** | destination | 0.009 s |
| Header, 10 KB | 5 | 8,400 (7,200 to 9,943) | 84.5% | destination | 0.011 s |
| Form, 10 KB | 5 | 2,400 (all runs the same) | 24.1% | destination | 0.010 s |
| Upload, 10 KB | 5 | 0 (all runs the same) | 0% | destination | 0.001 s |
| Web address, slow, 10 KB | 1 | 1,980 | 19.9% | destination | 34.2 s |
| Header, slow, 10 KB | 1 | 2,400 | 24.1% | destination | 38.2 s |
| Form, slow, 10 KB | 1 | 2,520 | 25.3% | destination | 42.5 s |
| Web address, 1 MB | 3 | 10,200 (8,400 to 10,800) | 1% | destination | 0.010 s |
| Header, 1 MB | 3 | 12,000 (9,600 to 16,200) | 1.2% | destination | 0.009 s |
| Form, 1 MB | 3 | 2,400 (all runs the same) | 0.2% | destination | 0.011 s |
| Upload, 1 MB | 3 | 0 (all runs the same) | 0% | destination | 0.000 s |

![Bytes that got out of other parts of a web request](figures/fig_router_web.png)

The same file, hidden in other parts of a DNS question:

| Attack | Runs | File bytes that got out, median (range) | Share of the file | Limit that caught it | Alert after |
|---|---|---|---|---|---|
| Not text, 10 KB | 5 | 2,240 (2,240 to 2,310) | 22.5% | destination | 0.048 s |
| Behind the name, 10 KB | 5 | 2,205 (2,170 to 2,240) | 22.2% | destination | 0.056 s |
| Not text, slow, 10 KB | 1 | 1,575 | 15.8% | destination | 99.5 s |
| Behind the name, slow, 10 KB | 1 | 1,290 | 13% | destination | 88.0 s |
| Not text, 1 MB | 3 | 2,275 (2,240 to 2,275) | 0.2% | destination | 0.046 s |
| Behind the name, 1 MB | 3 | 2,205 (all runs the same) | 0.2% | destination | 0.050 s |

![Bytes that got out of other parts of a DNS question](figures/fig_router_dns.png)

- **Caught is not the same as saved.** In 16 of the 83 runs the whole 10 KB file was out before the block landed: 5 ICMP fast, 4 HTTP fast, 5 web
  address and 2 header runs. All of them were sent at full speed.
- **The larger the file, the better it works.** The amount that gets out stays about the same, so its share shrinks. From a 1 MB file, at most
  1.6% got out.
- **The device limit was needed.** Split over 10 domains, no single domain reached 4 KB.
- **No DNS theft of 10 KB got out completely.** DNS carries only 35 bytes per question, so it is slow enough for LeakGuard.
- **Uploads are stopped by the firewall itself,** so nothing of the file got out.

Source: `router/router_runs.csv`, `router/router_table.csv`. Picture: [router_block.png](screenshots/router_block.png).

### The web gap, before and after

The version of 25 December read only the cookies. The same thefts were run against it, with blocking on:

| Data hidden in | Runs | Old version | Final version |
|---|---|---|---|
| Web address, 10 KB | 3 old, 5 new | all of it got out, **no alert** | alert in all runs, 100% got out |
| Header, 10 KB | 3 old, 5 new | all of it got out, **no alert** | alert in all runs, 84.5% got out |
| Form, 10 KB | 3 old, 5 new | all of it got out, **no alert** | alert in all runs, 24.1% got out |
| Upload, 10 KB | 3 old, 5 new | all of it got out, **no alert** | alert in all runs, 0% got out |
| Upload, 1 MB | 1 old, 3 new | all of it got out, **no alert** | alert in all runs, 0% got out |

**The fix has a price.** LeakGuard now does more work for each web request. The cookie theft of 10 KB got out completely in 4 of 5 runs, and in 1 of 5
runs with the old version. The time from packet to block for web thefts by cookie went from 12.9 to 21.9 ms (median).

Source: `router/before-web-fix/web-gap/router_runs.csv`, `router/before-web-fix/router_runs.csv`.

### The DNS gap, before and after

LeakGuard first read only the name in a DNS question. All bytes that are not text looked the same to it, and it skipped what stands behind the
name. The same thefts were run against that version, with blocking on:

| Data hidden in | Runs | Old version | Final version |
|---|---|---|---|
| Name, not text, 10 KB | 3 old, 5 new | all of it got out, **no alert** | alert in all runs, 22.5% got out |
| Behind the name, 10 KB | 3 old, 5 new | all of it got out, **no alert** | alert in all runs, 22.2% got out |
| Name, not text, 1 MB | 1 old, 3 new | all of it got out, **no alert** | alert in all runs, 0.2% got out |
| Behind the name, 1 MB | 1 old, 3 new | all of it got out, **no alert** | alert in all runs, 0.2% got out |

The old version did catch our first attack of this kind (3 of 3 runs). There, the number of each piece still stood in the name as text.

Source: `router/before-dns-fix/dns-gap/router_runs.csv`, and `number-in-text/` in the same folder.

### iodine, sending a 1 MB file

| Mode | LeakGuard | Runs | Bytes that arrived | Share |
|---|---|---|---|---|
| DNS | only watching, stopped after 10 s | 3 | 106,290 to 114,450 | 10.4 to 11.2% |
| DNS | blocking | 3 | 1,078 to 2,156 | 0.1 to 0.2% |
| Raw | first version, blocking | 3 | 1,025,367 | **100%, no alert** |
| Raw | fixed version, blocking | 3 | 126,772 / 427,534 / 579,532 | 12 to 57% |

Raw mode moves 1 MB in under 0.2 seconds. The alert comes within 7 ms, but a lot is already on its way.

The iodine runs were done before the ping rule, the web check and the DNS check were added. The DNS check does touch iodine's DNS mode, because it
writes its names in bytes that are not text. These names now count in full, so the alert should come at the same time or earlier. We did not
measure this again.

Source: `router/iodine_runs.csv`, `router/before-fix/iodine_runs.csv`.

### Normal traffic with blocking on

| Test | Version | Events | Marked unusual | Wrong blocks |
|---|---|---|---|---|
| Mixed traffic | first | 1,075 | 323 | 0 |
| Mixed traffic | after the iodine fix | 1,104 | 335 | 0 |
| Mixed traffic | after the ping fix | 1,058 | 327 | 0 |
| Mixed traffic | after the web fix | 1,133 | 378 | 0 |
| Mixed traffic | final | 1,172 | 396 | 0 |
| One ping left running, 2 minutes | before the ping fix | 120 | 94 | **1, after 99 s** |
| One ping left running, 8 minutes | after the ping fix | 480 | 453 | 0 |
| One ping left running, 8 minutes | after the web fix | 480 | 454 | 0 |
| Web without HTTPS, 55 seconds | after the web fix | 1,844 | 869 | 0 |
| Web without HTTPS, 56 seconds | final | 1,882 | 909 | 0 |

Mixed traffic is 30 real websites in Firefox, 60 pings to 6 servers, 40 plain web pages and one round of lab traffic, in about 2 minutes. The
final version used 2,055 B of the 16,384 B device limit. The new DNS check added 199 B of that.

The ping test was not repeated after the DNS fix, which does not touch pings.

Web without HTTPS is 400 software packages from Kali's server, 122 files from small websites, pages in Firefox, searches and connection
checks. The packages and websites are not the ones the model learned from. Only example.com and the connection checks are in both. In the
last run it used 6,219 B of the 16,384 B device limit, and 2,055 B of the 4,096 B for one server. This is the normal traffic that came closest to the limits.

The upload limit in the firewall dropped nothing in these three tests.

Source: `router/normal_*`, `router/ping_*`, `router/web_*`, and the same names in the `router/before-...` folders.

### Same answers as the original?

Yes. On all 9 recordings, `router_guard.py` and `ai_detector.py` give the same verdicts and the same alert times. This was checked again
on 26 December 2026.
