# 8. Limitations

Previous: [Results](07-results.md) | [Main page](../README.md) | Next: [Reference](09-reference.md)

The project is a pilot study. This page lists what it does not prove, and what gets past the detectors.

## The data

- **The normal sample is small.** 358 real events, of which 357 are DNS and 1 is a web request. There are no real pings. "0% false alarms"
  is true for this sample only.
- **Real browsing comes from one person** and lasted 21.5 minutes.
- **The router was never tested with a real user's full day.** Each mixed test lasted about 2 minutes and was made by a script. 16 KB per
  day may be too low for heavy use.
- **The ping and cookie models learned from very little:** 30 pings and 46 web requests.
- **The web address model learned from one Kali machine:** mostly software downloads, a few small websites and searches. Most real websites use
  HTTPS, which LeakGuard cannot read anyway.

## The attacks

- The recorded attacks all come from our own tool. One public tool (iodine) was tested, on the router only. No real malware was used.
- Slow, stealth and 10-domain runs were done once each.
- The web address model was changed once after we saw which normal updates it would block. The attacks were not used to tune it.
- Everything ran inside one PC. Real networks are slower and lose packets.

## The comparison

- One Suricata rule set with default settings. This is **not a verdict on Suricata in general**. Other rules could do better.
- LOF was chosen after Isolation Forest failed on the same recordings, so the choice of model was not blind.
- Stealth was designed to beat v2. The three other detectors were not attacked in the same targeted way.
- Only v3 ran live. Suricata, v1 and v2 were compared on recordings.

## What v3 and LeakGuard cannot stop by design

- **Small thefts.** Anything below 4,096 counted bytes to one destination raises no alert.
- **Patient thieves.** Up to 4 KB per destination and 16 KB per device can leave every day, for ever.
- **Fast small files.** A 10 KB file sent at full speed was often gone before the block, although it was detected: by ping in 5 of 5 runs, in a
  web address in 5 of 5, in a cookie in 4 of 5 and in a header in 2 of 5.
- **Fast tunnels.** iodine's raw mode still got 12 to 57% of a 1 MB file out.

## What gets past LeakGuard

`test_blind_spots.py` gives LeakGuard made-up packets with hidden data and prints when the first alert comes. Checked on 26 December 2026. The
output is saved in `results/router/blind_spots.txt`.

It first plays 34 tricks: 22 inside web requests, for example data in the address, in headers, in forms or written as spaces and tabs, and
12 inside DNS questions, for example in bytes that are not text, behind the name, in capitals or in the places of the dots. LeakGuard
catches all 34. Before 26 December it read only cookies and DNS names.

These still get past:

| Data hidden in | Result |
|---|---|
| Web address, 6 bytes at a time | **no alert**, all 30,000 B |
| Web address that looks like a software package | **no alert**, all 15,000 B |
| Cookie on port 8080 | **no alert**, all 60,000 B |
| Cookie, while the device changes its own address every 4 requests | **no alert**, all 60,000 B |
| IPv6 | **no alert**, all 60,000 B |
| Pings of 60,000 bytes, sent in pieces | alert after 180,000 B, because only the first piece of each ping is counted |
| Forms of 60,000 bytes, sent in IP pieces | alert after 180,000 B, for the same reason |
| DNS name made of 4 real words | **no alert**, all 6,000 B, about 2 B per question |
| Capitals in a short DNS name | **no alert**, all 5,000 B, about 1 B per question |
| The 2-byte number of a DNS question | **no alert**, all 10,000 B, 2 B per question |

The reasons:

- **Small pieces in a web address look normal.** Pieces of up to about 12 bytes can get through. Pieces of 18 bytes or more were caught in every form
  we tried. The thief needs many requests: about 1,700 for our 10 KB file.
- **Only port 80 is read.** Detectors v1, v2 and v3 read only the cookies there and miss every other part of a web request.
- **A DNS question can always carry a few bytes.** Its number has to change every time, and a name of real words looks normal to the model. The
  thief needs many questions: about 5,000 for our 10 KB file.
- **Detector v3 still reads only the DNS name,** and bytes that are not text all look the same to it. Only LeakGuard has the new check.
- **A device is known only by its IP address.** With a new address it gets new budgets and is no longer blocked.
- **IPv6 is neither checked nor blocked.** The insider in our lab has IPv6 switched off.
- **Encrypted traffic is not readable.** HTTPS hides cookies, and DNS over HTTPS or TLS hides DNS names. DNS over TCP is not checked either.
- **Other channels are not checked at all,** for example timing between packets or unused header fields.

These gaps were found by reading the code and with made-up packets. They are not fixed.

## What LeakGuard may block by mistake

- **An upload of more than 4 KB to a website without HTTPS**, for example a photo in a form. LeakGuard cannot tell it from a theft. Most
  websites use HTTPS, where this does not happen.
- **A very large software update over plain HTTP.** The 394 updates waiting on our Kali machine and random sets of 1,000 packages raised no
  alert in an offline check. Sets of 2,000 packages were blocked at some speeds.
- **Programs that use port 80 for something other than web requests.** Everything they send counts in full.
- **The command `dig`.** It puts 8 new random bytes behind every DNS question. After about 110 lookups in one day the device is blocked
  (checked live: 108 were fine, the alert came before the 120th). `nslookup` does not do this. Leaving these bytes out would give a thief 8 bytes per question.
- **Names of devices with spaces or foreign letters in normal DNS questions.** They count in full. Websites with foreign letters are not affected,
  because they are sent as `xn--` names.

## The fixed rules

- After the ping rule, about 2 bytes per ping can hide in tiny clock changes at one ping per second.
- The ping rule knows only the ping program of 64-bit Linux. Other systems that put the time inside a ping were not tested and may still be
  blocked by mistake.

## The router

- Tested with one device behind the router. Several devices at once were not tested.
- The router is a virtual machine on a fast PC. A real home router was not tested.
- Budgets are kept in memory. Starting LeakGuard again resets them and removes all blocks.
- LeakGuard does not start by itself when the router starts.

## Ideas for later

- Let the router answer all DNS questions itself, so a device cannot reach a foreign server on port 53.
- Know devices by their hardware address as well as their IP address.
- Count every piece of a large packet.
- Slow a device down before the limit is reached, so fast small thefts lose less.
- Record several people for full days and measure false alarms again.
