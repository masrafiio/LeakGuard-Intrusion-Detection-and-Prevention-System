# 5. LeakGuard on the router

Previous: [The detectors](04-detectors.md) | [Main page](../README.md) | Next: [Running the experiments](06-running-experiments.md)

LeakGuard is detector v3 running live on an OpenWrt router. When a device leaks too much, the router cuts it off.

Script: `router_guard.py`. Model: `model.json`, made by `export_model.py`.

## Why it had to be rewritten

`ai_detector.py` needs Scapy and scikit-learn, which are too big for a router with 256 MB of memory. So the work is split:

- **Training** happens in Kali. `export_model.py` saves the finished model as numbers in `model.json` (183 KB). It holds
  lengths, entropy and counts, and no website names.
- **Scoring** happens on the router, in plain Python with no extra libraries. It uses 13 to 14 MB of memory.

`test_router_guard.py` runs both versions on all 9 recordings and compares them. They give the same verdicts and the same alert
times. The checks of the whole web request and the whole DNS question (below) are extra: only LeakGuard has them.

## What happens to each packet

```
packet from a device on the inside
        |
        v
DNS question, ping, or web request?  -- no -->  ignored
        | yes
        v
AI model: unusual?                   -- no -->  nothing is counted
        | yes
        v
content seen before?                 -- yes ->  nothing is counted
        | no
        v
add its size to two budgets
   destination budget   4,096 B per device and destination, 24 h
   device budget       16,384 B per device, all destinations and channels together, 24 h
        |
        v
over a limit?  -- yes -->  ALERT, and the firewall drops this device's traffic for 1 hour
```

## What is read in a web request

Until 26 December LeakGuard read only the cookies, like detectors v1, v2 and v3. A thief could put the data anywhere else in the request.
Now it reads the whole request to port 80:

| Part of the request | How it is judged |
|---|---|
| Cookie values | AI model, as before |
| Web address, and the address of the page before (`Referer`) | A fourth AI model, trained on normal web addresses |
| Every other header line, and the names of the cookies | Counts in full the first time a device sends it. A browser repeats the same lines, so they add nothing new |
| Forms, uploads, and anything that is not a normal web request | Counts in full |

A request that is cut over several packets is put together first. If its end does not come within 1 second, or it gets longer than 2,048
bytes, what was sent counts in full.

**What the fourth model learned from.** `normal_web.sh learn` makes ordinary web traffic: 1,000 software packages from Kali's server, small
websites, pages in Firefox, searches, and the connection checks of phones and laptops. 500 of the addresses are in the model. It measures
each address like a DNS name: length, number of parts, longest part, entropy, digits, vowels, and how many different addresses the
device asked that server for in 60 seconds.

The large software download matters. Our first model had seen only 100 packages, and a check showed that it would have blocked a normal
Kali update at package 273.

## What is read in a DNS question

Detectors v1, v2 and v3 read only the name. Until the last change on 26 December LeakGuard did the same. Now it reads the whole question:

| Part of the question | How it is judged |
|---|---|
| A name of letters, digits, `-` and `_` | AI model, as before |
| A name with any other byte | Counts in full. None of the 447 names in our normal recordings has one |
| Everything around the name: the type of the question, settings, and what stands behind it | Counts in full the first time a device sends it. Our real browsing had only 3 different versions of this part in 357 questions |
| The same letters with other capitals | New content. It still counts only if the AI model finds the name unusual |
| The same letters with the dots in other places | Counts in full |

The 2-byte number of each question is not counted. It has to be different every time.

## Speed

LeakGuard reads copies of the packets and does not hold them back. The packets that arrive while it is still thinking get
through. This is why a very fast, very small theft can finish before the block.

## The two budgets

| Budget | Limit | Catches | Where the number comes from |
|---|---|---|---|
| Destination | 4,096 B per day | A thief who sends everything to one place | Paxson et al., USENIX Security 2013 |
| Device | 16,384 B per day | A thief who splits the file over many domains or channels | Our own choice |

## Blocking

LeakGuard adds its own table, `inet leakguard`, to the router's firewall (nftables). A blocked address goes into a list with a time
limit. While it is on the list:

- everything the device sends **through** the router is dropped, not only the attack
- its DNS questions **to** the router are dropped too
- other devices are not affected

**Uploads have their own limit in the firewall.** A 1 MB upload crosses our network in a few milliseconds, before any program can react. So
with `--block` the firewall itself also counts. It lets through only 4 KB of upload data per device and web server in one minute and
drops the rest at once. Ordinary requests are not counted: a packet counts only if it is bigger than 640 bytes and does not begin
like a normal request.

When the hour is over and the device sends new unusual data while still over its budget, it is blocked again.

## Fixed rules that are not AI

Counting headers, forms, uploads and parts of a DNS question in full (above) are fixed rules. There are two more, for port 53 and ping. All
were added after tests found a fault, and `ai_detector.py` does not have them.

**1. Anything on UDP port 53 that is not a DNS question counts in full.** The first version skipped such packets, and iodine's raw mode
got a whole 1 MB file out without an alert.

**2. The time inside an ordinary Linux ping is not counted.** Linux writes the current time into every ping, so each one looked
like new content. A normal ping was blocked after 99 seconds. The first 16 bytes are now left out, but only if the ping is ordinary in
every way:

- the filler is the standard Linux filler
- the time inside runs like a real clock (jumps of at most 0.05 s)
- there are at most 70 pings a minute to that address

`test_router_guard.py` tries to abuse this rule:

| Made-up pings | Result |
|---|---|
| Ordinary ping for 2 hours | no alert |
| Data in the whole time field | caught after 73 s |
| Data only in the microseconds | caught after 110 s |
| Data in the filler | caught after 73 s |
| Tiny clock changes, 20 pings a second | caught after 7 s |
| Tiny clock changes, 1 ping a second | **not caught**, about 2 bytes per ping |

## Using it

On the router:

```bash
cd /root/leakguard
python3 router_guard.py --iface br-lan --lan 10.10.10.0/24 --block
```

| To do this | Do this |
|---|---|
| Watch only, without blocking | Leave out `--block` |
| Stop | Ctrl+C. It prints the totals |
| Unblock everyone | `nft delete table inet leakguard` |
| See who is blocked | `nft list set inet leakguard blocked` |
| See what the firewall dropped | `nft list chain inet leakguard forward` |
| Save every event to a file | Add `--log /tmp/guard.csv` |
| Try it on a recording | `python3 router_guard.py --pcap file.pcap --lan 192.168.160.130/32` |

**Stopping LeakGuard does not unblock anyone.** The block stays until its hour is over or the table is deleted. The upload limit stays
until the table is deleted.

LeakGuard does not start by itself when the router starts. The budgets are kept only in memory: starting it again resets all budgets
and removes all blocks.

### Reading an alert

```
ALERT {"time_s": 0.501, "action": "BLOCKED", "client": "10.10.10.10", "budget": "destination",
       "limit_bytes": 4096, "counted_bytes": 4156, "destination": "192.168.160.131 cdn-update.lab",
       "seconds_since_first_unusual": 0.054, "block_call_ms": 1.86, "packet_to_block_ms": 2.47}
```

| Field | Meaning |
|---|---|
| `time_s` | Seconds since LeakGuard saw its first packet |
| `action` | `BLOCKED`, or `alert` when it only watches |
| `client` | The device |
| `budget` | Which limit was passed: `destination` or `device` |
| `counted_bytes` | How much the budget holds now |
| `destination` | Where the last piece went |
| `seconds_since_first_unusual` | Time from the first counted event to the alert |
| `block_call_ms` | How long the firewall command took |
| `packet_to_block_ms` | Time from the arrival of the packet that crossed the limit to the block |
| `repeat` | Appears when a device is blocked again after its hour ended |

## How fast and how heavy

| Measured | Value |
|---|---|
| Memory | 13 to 14 MB of the router's 256 MB |
| Time from packet to block | median 2.5 ms (DNS), 3.8 ms (ping), 17.3 ms (web), highest 46.7 ms |
| The same for each kind of web theft | median 21.9 ms (cookie), 24.1 ms (address), 22.0 ms (header), 2.8 ms (form), 2.5 ms (upload) |
| Processor time in the normal traffic test | 4.4 s in 142 s, for 36,184 packets (about 3% of one processor) |

Cookies, addresses and headers sent at full speed take longest. Hundreds of requests arrive per second, and each one is measured and scored while
the next ones are already passing.

The router VM uses one core of a fast desktop processor. A real home router would be slower, and we did not test one.
