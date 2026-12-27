# 1. Overview

[Back to the main page](../README.md) | Next: [Lab setup](02-lab-setup.md)

## The problem

Companies block many ways of sending files out, but some traffic has to be allowed or nothing works. Computers need DNS
to find websites, ping to test connections, and web pages to do their work. A thief inside the network can hide a file
inside that allowed traffic. This is called a **covert channel**: a way to send data through something that was not
made for carrying it.

## The questions

1. Can a file be carried out completely through DNS, ping and web cookies?
2. How much speed does the thief give up to look normal?
3. Does a free intrusion detection system (Suricata with the ET Open rules) notice?
4. Can simple rules of our own notice, and how often do they accuse normal traffic?
5. Does a model that has only seen normal traffic do better?
6. If the detector runs live on a small router and blocks the thief, how much still gets out?

[Results](07-results.md) answers them in the same order.

## The story in short

1. **Attack.** A sender on one machine cuts the file into pieces and hides each piece in a DNS name, a ping or a cookie. A
   receiver on another machine puts the file back together and checks its hash.
2. **Baseline.** Every run is recorded and replayed through Suricata.
3. **Detector v1.** Fixed rules, for example "very long or random-looking DNS names". It catches everything, but real
   websites also use random-looking names, so it gives false alarms.
4. **Detector v2.** Odd DNS names count only when many of them go to one domain in a short time. The false alarms are gone.
   A thief who knows the rule can stay just under it, and our "stealth" run does.
5. **Detector v3 (AI).** A model learns what normal traffic looks like and marks anything far from it as unusual. A
   **leak budget** adds up the unusual bytes per destination and raises an alert above 4 KB in 24 hours. Going slower no
   longer helps the thief, because the total still adds up.
6. **LeakGuard.** Detector v3 rewritten to run live on an OpenWrt router. It adds a second budget per device and blocks
   the device when a budget is passed.
7. **A real tool.** iodine, a public DNS tunnel program, was used to check that LeakGuard does not only catch our own
   tool. It found a real hole, which we then fixed.

## Who is who

| Role | In the lab | Can do | Cannot do |
|---|---|---|---|
| Insider | Kali VM with the secret file | Run any program and send DNS, ping and web traffic | Change the router |
| Receiver | Kali VM that plays the attacker's server | Answer DNS, ping and web requests | See inside the company network |
| Defender | Suricata, our detectors, the router | See all packets that leave the insider | See inside the insider's computer |

## What is new and what is not

Finding data hidden in DNS is a known research topic, also with machine learning and also on routers. The sources are
listed [at the end of this page](#sources). What this project adds:

- three channels compared in one lab, with the same file and the same measurements
- speed measured against stealth for each channel
- one leak budget that works the same way for all three channels
- a second budget per device, which catches a thief who splits the file over many domains (Paxson et al. suggested this for DNS as future work)
- live blocking on a 256 MB router, with the amount that got out before the block measured in bytes
- faults found by our own tests and fixed, with the results before and after kept

The 4 KB per day figure is from Paxson et al. (USENIX Security 2013). The 16 KB device limit is our own choice.

## Ethics

- All attacks ran between our own virtual machines on a private network inside one PC.
- The stolen file is made-up data from `make_secret.py`.
- The only traffic to the internet was ordinary: opening public websites, pinging public servers and loading plain web
  pages.
- One recording holds real browsing by a group member. It stays on that person's PC and is not in this folder.

## Sources

1. V. Paxson et al., "Practical Comprehensive Bounds on Surreptitious Communication Over DNS," USENIX Security 2013, pp. 17-32. Source of the 4 KB per day figure. https://www.usenix.org/conference/usenixsecurity13/technical-sessions/presentation/paxson
2. A. Nadler, A. Aminov, A. Shabtai, "Detection of Malicious and Low Throughput Data Exfiltration Over the DNS Protocol," Computers & Security, vol. 80, pp. 36-53, 2019. Isolation Forest trained on normal traffic. https://arxiv.org/abs/1709.08395
3. Y. Ozery, A. Nadler, A. Shabtai, "Information Based Heavy Hitters for Real-Time DNS Data Exfiltration Detection," NDSS 2024. Detects down to 0.7 B/s. https://doi.org/10.14722/ndss.2024.24388
4. M. Hamidouche, B. F. Demissie, B. Cherif, "Real-time Threat Detection Strategies for Resource-constrained Devices," DCOSS-IoT 2024, pp. 211-218. DNS tunnel detection on a router. https://doi.org/10.1109/DCOSS-IoT61029.2024.00038
5. M. Breunig, H.-P. Kriegel, R. Ng, J. Sander, "LOF: Identifying Density-Based Local Outliers," ACM SIGMOD 2000. https://doi.org/10.1145/335191.335388
6. F. T. Liu, K. M. Ting, Z.-H. Zhou, "Isolation Forest," IEEE ICDM 2008, pp. 413-422. https://doi.org/10.1109/ICDM.2008.17
