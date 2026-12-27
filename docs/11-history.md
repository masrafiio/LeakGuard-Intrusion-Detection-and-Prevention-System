# 11. History and decisions

Previous: [Troubleshooting](10-troubleshooting.md) | [Main page](../README.md) | Next: [Glossary](12-glossary.md)

## Timeline (December 2026)

| Date | What happened |
|---|---|
| 19 | Topic chosen. The first plan had a separate gateway VM running Suricata |
| 22 | Plan made smaller: two Kali machines, recordings, and analysis afterwards. Scripts written, all runs recorded |
| 22 | v1 tested on real browsing and gave 10.6% false alarms, which led to v2. The stealth run was made to beat v2 |
| 25 | AI detector v3 added |
| 25 | Router built, LeakGuard written and tested live. Two faults found and fixed, and the attacks repeated |
| 26 | Documentation written. A check of the code found more gaps, now listed in [Limitations](08-limitations.md#what-gets-past-leakguard) |
| 26 | The web gap closed: LeakGuard reads the whole web request, and the firewall limits uploads. All attacks and normal tests repeated |
| 26 | The DNS gap closed: LeakGuard reads the whole DNS question. The DNS attacks and two normal tests repeated |

## Decisions and reasons

| Decision | Reason |
|---|---|
| Record first, analyse later | Every detector sees exactly the same packets, and runs can be repeated without attacking again |
| Three channels: DNS, ping, cookies | Most networks let all three out |
| Own sender, not only existing tools | Size and speed can be controlled, and it is the same file in every channel |
| Wait for an answer to every message | No loss, so "the file arrived" is certain. It costs speed |
| v1 and v2 without AI | Every alert can be explained in one sentence |
| AI trained only on normal traffic | It cannot learn our own attacks by heart, and new attacks are not a problem in principle |
| LOF and not Isolation Forest | Isolation Forest missed both cookie thefts |
| Standard settings for LOF | Tuning them on the test data would make the result look better than it is |
| A budget, not single alerts | The model alone marks 32% of real events as unusual |
| 4 KB per destination and day | Taken from Paxson et al. (2013), not tuned by us |
| 16 KB per device and day | Our choice: four times the destination limit. It catches a file split over many domains |
| Train in Kali, score on the router | scikit-learn does not fit on a small router |
| Block the whole device | Blocking only one destination would let the thief move to the next |
| Block for 1 hour, not for ever | A wrong block ends by itself |
| Judge web addresses with AI, but count headers and forms in full | Normal addresses change all the time. Normal header lines repeat, and normal forms are small |
| The firewall itself limits uploads | A program needs a few milliseconds to react. In that time 1 MB was already gone |
| The web address model is only in LeakGuard, not in v3 | The comparison of Part 1 stays as it was measured |

## Faults found and fixed

| Fault | How it was found | Fix |
|---|---|---|
| v1 flags normal websites | Test with real browsing | v2, burst rule |
| v2 misses a thief who stays below its limit | Our own stealth run | v3, budget over 24 hours |
| Isolation Forest misses cookie thefts | Test on the recordings | LOF |
| A device could leak again after its block ended | Reading the code | It is blocked again if it still leaks |
| iodine's raw mode got a 1 MB file out without an alert | Test with iodine | Anything on port 53 that is not a DNS question counts in full |
| An ordinary ping was blocked after 99 s | Test with a 2-minute ping | The time inside an ordinary ping is not counted |
| LeakGuard read only cookies on the web. Data in the address, a header or a form got out without an alert (13 of 13 live runs) | Reading the code, then a live test | The whole request is read |
| The new check could be fooled with bytes that are not text, with spaces after a cookie, and in front of `://` in the referer | Reading the new code before the live test | Such lines count in full. `test_blind_spots.py` plays all these tricks |
| A 1 MB upload raised an alert and still got out completely | Live test | Upload limit in the firewall |
| A normal Kali update would have been blocked at package 273 | Offline check with the 394 updates that were waiting | The model learned again, from a recording with 1,000 packages |
| LeakGuard read only the name in a DNS question, and only its letters and digits. Data in other bytes or behind the name got out without an alert (8 of 8 live runs) | `test_blind_spots.py`, then a live test | The whole question is read |
| Our first attack with bytes that are not text was caught by the old version | Live test | The number of the piece still stood there as text. The attack now hides that too |
| First iodine "raw" runs were really in DNS mode | Reading iodine's own output | The server now announces the right address, and the script records the mode really used |

After each fix the attack runs it could affect were repeated: after the web fix all of them, after the DNS fix the DNS runs. Only the iodine runs
were not repeated after the ping, web and DNS fixes. The older runs are kept in the `before-...` folders in `results/router/`, so before and after can be compared.

## Tried and dropped

- **A gateway VM with live Suricata.** Too much work for the time. Suricata was run on recordings.
- **Isolation Forest.** Kept only as a comparison.
- **A 4 KB line in the router figure.** Misleading: the limit counts text in the packets, and the figure shows file bytes.
