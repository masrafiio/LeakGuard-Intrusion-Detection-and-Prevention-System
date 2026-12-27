# 4. The detectors

Previous: [The attack](03-attack.md) | [Main page](../README.md) | Next: [LeakGuard on the router](05-router-leakguard.md)

All four detectors read the same recordings, so the comparison is fair. Each one looks only at traffic that leaves the
insider.

| Detector | Script | Idea in one line |
|---|---|---|
| Suricata | `replay.py` | Compares packets with a list of known bad patterns |
| v1 | `detector.py` | Fixed limits on how odd a name, ping or cookie may look |
| v2 | `detector.py --dns-burst` | As v1, but odd DNS names count only in large numbers |
| v3 | `ai_detector.py` | Learns normal traffic, then counts the unusual bytes per destination |

## Suricata, the baseline

`replay.py` plays each recording through Suricata with the free ET Open rules. Many alerts have nothing to do with the
theft, so an alert counts as a detection only if all three are true:

1. It is about traffic between the insider and the receiver.
2. It is not a checksum alert. We recorded on the sending machine, before the network card fills in the checksum, so every
   outgoing packet looks broken.
3. The same alert does not also appear on normal traffic. For example, "Python web server" and "Discord domain" alerts
   appear there too.

Suricata itself also runs with checksum checks off (`-k none`), so those packets are not skipped.

## Detector v1: fixed rules

| Rule | Fires when | Default |
|---|---|---|
| `dns_long_label` | One part of the subdomain is longer than the limit | 40 characters |
| `dns_random_label` | A part of 16 or more characters has high entropy | above 3.5 bits per character |
| `dns_many_names` | Many different names under one domain within the window | more than 20 in 60 s |
| `icmp_odd_payload` | The ping filler is not the standard Linux or Windows pattern | none |
| `http_cookie_churn` | One cookie takes many different values within the window | more than 10 in 60 s |
| `http_random_cookie` | A cookie of 40 or more characters has high entropy | above 4.5 bits per character |

**Entropy** is a number for how random a text looks. A word such as `mail` is low, and `mfrggzdfmztwq2lk` is high. Base32 and
base64 data always look random.

**Weakness:** large websites use random-looking server names too. v1 wrongly flagged 38 of 358 real events (10.6%).

## Detector v2: rules plus burst

One odd DNS name is no longer an alert. An alert needs **more than 20 odd names under one domain within 60 seconds**
(`dns_odd_burst`). Real websites use a few such names, and a theft uses hundreds. The ping and cookie rules stay the same.

**Weakness:** the limit can be calculated. A thief who sends 20 names a minute with 15 bytes each stays hidden:
20 x 15 / 60 = 5 bytes per second. Our stealth run sends 3.9 bytes per second, and v2 misses it.

`sensitivity.py` repeats v1 and v2 with other limits, to show what each one costs. The results are in
[Results](07-results.md#what-happens-with-other-limits).

## Detector v3: AI plus leak budget

v3 works in two steps. The AI decides whether one event is unusual. The budget decides whether there is enough unusual data to
raise an alert.

### Step 1: turn every event into numbers

| Channel | Measured for each event |
|---|---|
| DNS | name length, number of parts, longest part, entropy, share of digits, share of vowels, different names under this domain in 60 s |
| Ping | content length, entropy, share of readable characters, pings to this address in 60 s |
| Web | number of cookies, total cookie length, longest value, entropy, different values of one cookie in 60 s |

Sizes and counts are put on a log scale, so 60 against 30 characters matters and 1,060 against 1,030 does not. Then every
measurement is scaled to the same range. Differences below 0.1 count as noise.

### Step 2: ask the model

The model is **Local Outlier Factor (LOF)**. For a new event it finds the 20 most similar normal events and compares two things:

- how close those 20 are to each other
- how far the new event is from them

A score near 1 means the event sits among normal ones. A score **above 1.5** means it is unusual. The 20 and the 1.5 are the
standard settings of scikit-learn. We did not tune them.

There is one model per channel. They were trained on normal traffic only: 447 DNS lookups, 30 pings and 46 web requests.
The model never saw an attack.

### Step 3: count the leak

The model alone is not usable as an alarm: it marks 116 of 358 real events as unusual (32%). So one unusual event is not an
alert. Its content is added to a budget for its destination:

| Channel | What is counted | Destination |
|---|---|---|
| DNS | characters of the subdomain | DNS server + domain |
| Ping | bytes of the ping content | address |
| Web | characters of the cookie values | address |

- The same content is counted only once per destination. A website that sends the same cookie every time adds nothing new.
- When a destination passes **4,096 bytes within 24 hours**, the alert is raised.

An example, from the DNS fast run:

| Event | Content counted | Budget used |
|---|---|---|
| `s285.dns-fast.cdn-update.lab` | `s285` + `dns-fast` = 12 characters | 12 B |
| `0-on2h....dns-fast.cdn-update.lab` | 58 + 8 = 66 characters | 78 B |
| ... | | |
| 63rd lookup | | 4,156 B: **alert after 0.043 s** |

The budget counts the **text in the packet**, and that is longer than the file bytes inside it. For this run, 4,096 counted bytes hold
only about 2,100 bytes of the file.

### How we kept the test honest

- Normal traffic was split into two halves by time. Each half was scored by a model trained on the other half, so no normal
  event was judged by a model that had already seen it.
- Attack runs were scored by a model trained on all normal traffic.
- A second model, **Isolation Forest**, went through the same steps. It was our first choice, and it missed both cookie
  thefts: it marked only 2 of 19 and 2 of 168 events. Our normal cookies never change, and Isolation Forest cannot judge values
  outside the range it has seen. LOF was chosen after this, on the same recordings.

## Compared

| | Suricata | v1 | v2 | v3 |
|---|---|---|---|---|
| Needs normal traffic to learn from | no | no | no | yes |
| Easy to explain an alert | yes | yes | yes | partly: the budget yes, the score less so |
| First alert on slow DNS | none | 0.001 s | 20.5 s | 119.6 s |
| Still catches a thief who goes slower | no | yes | no | yes, above 4 KB per day |
| Misses very small thefts | yes | no | in DNS, up to 20 lookups | yes, below the budget |

No detector is best at everything. v1 and v2 react sooner. v3 is the only one that caught every run without false alarms.
Using v2 and v3 together would make sense.

All detectors look only at DNS on UDP port 53, pings, and cookies on port 80. [LeakGuard](05-router-leakguard.md#what-is-read-in-a-web-request), the live
version of v3, reads the whole web request.
[Limitations](08-limitations.md) lists what this leaves out.
