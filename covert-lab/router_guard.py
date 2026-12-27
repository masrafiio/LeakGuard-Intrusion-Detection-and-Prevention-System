#!/usr/bin/env python3
"""LeakGuard: the AI detector (v3) running live on a router, with automatic blocking.

Uses only the Python standard library (no scapy, no scikit-learn), so it runs on a small
OpenWrt router. The model comes from export_model.py (model.json).

For every DNS query, ping and plain-HTTP request leaving a LAN device it
  1. measures the same features as ai_detector.py,
  2. scores them with the exported Local Outlier Factor model ("unusual" or not),
  3. adds the NEW unusual content to two leak budgets:
         destination budget   4 KB per device + destination per 24 h  (Paxson et al. 2013)
         device budget       16 KB per device per 24 h, all destinations and all three
                             channels added together. It catches a thief who splits the file
                             over many domains or over DNS + ping + web at the same time.
  4. raises an alert when a budget is passed and, with --block, tells the router's firewall
     (nftables) to drop everything that device forwards.
A fast upload is over before any program can react. So with --block the firewall itself also counts:
it lets only 4 KB of upload data per device and web server through in one minute (see NFT_SETUP).
Four things here are not in ai_detector.py:
  - Packets to UDP port 53 that are not DNS questions (iodine's raw mode, for example) always count
    as unusual, with their full size.
  - A DNS name with bytes that are not letters, digits, "-" or "_" counts in full. What stands behind
    the name counts in full the first time a device sends it. Known letters with other capitals or
    with the dots in other places are new content.
  - The time inside an ordinary Linux ping is not counted, so a ping left running is not blocked.
  - The whole web request is read, not only the cookies: an address counts when a fourth model finds
    it unusual, a header line counts the first time a device sends it, and everything else (forms,
    uploads, anything that is not a web request) counts in full.

Live, on the router:
    python3 router_guard.py --iface br-lan --lan 10.10.10.0/24 --block
Test on a recording (no blocking):
    python3 router_guard.py --pcap pcaps/dns-slow.pcap --lan 192.168.160.130/32

Unblock everything:  nft delete table inet leakguard
"""
import argparse
import collections
import csv
import ipaddress
import json
import math
import re
import signal
import socket
import struct
import subprocess
import sys
import time

TWO_LEVEL_SUFFIXES = {"ac.bd", "com.bd", "gov.bd", "edu.bd", "net.bd", "org.bd", "co.uk", "ac.uk", "com.au"}
VOWELS = set("aeiou")
DAY = 24 * 3600
PACKET_OUTGOING = 4
PING_FILLER = bytes(i & 255 for i in range(65536))      # Linux ping: byte number i has the value i
PING_CLOCK_JUMP = 0.05                                  # seconds
PINGS_PER_MINUTE = 70                                   # ping sends one per second unless told otherwise
SO_TIMESTAMPNS = 35
WEB_START = (b"GET ", b"POST ", b"HEAD ")
WEB_FEATURES = ["address_length", "parts", "longest_part", "entropy", "digit_ratio", "vowel_ratio",
                "addresses_per_host"]                   # measured like a DNS name
NOT_TEXT = re.compile(rb"[^A-Za-z0-9_-]")               # never seen in the names of normal DNS questions
HEAD_LIMIT, HEAD_WAIT = 2048, 1.0                       # an unfinished request may be this big, for this long

Event = collections.namedtuple("Event", "client proto item features dest content")


# ---------- the same measurements as detector.py / ai_detector.py ----------

def entropy(data):
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(data).values())


def ratio(part, whole):
    return part / whole if whole else 0.0


def split_domain(name):
    labels = name.split(".")
    keep = 3 if ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES else 2
    return ".".join(labels[-keep:]), labels[:-keep]


def cookies(http_request):
    for line in http_request.split(b"\r\n")[1:]:
        if line.lower().startswith(b"cookie:"):
            for part in line[7:].decode(errors="replace").split(";"):
                name, _, value = part.strip().partition("=")
                if name:
                    yield name, value


class Window:
    """Counts how many different values a key had inside a sliding time window."""

    def __init__(self, seconds):
        self.seconds = seconds
        self.items = collections.defaultdict(collections.deque)

    def add(self, key, t, value):
        dq = self.items[key]
        dq.append((t, value))
        while dq and t - dq[0][0] > self.seconds:
            dq.popleft()
        return len({v for _, v in dq})


# ---------- reading packets ----------

def dns_question(data):
    """The first name in a DNS query as it was sent (a list of labels) and where it ends, or None."""
    if len(data) < 17 or data[2] & 0x80 or struct.unpack("!H", data[4:6])[0] == 0:
        return None
    labels, i = [], 12
    while i < len(data) and data[i]:
        n = data[i]
        if n > 63 or i + 1 + n > len(data):
            return None
        labels.append(data[i + 1:i + 1 + n])
        i += 1 + n
    return labels, i + 1


class Extractor:
    def __init__(self, lan, window):
        self.lan = ipaddress.ip_network(lan)
        self.names, self.pings, self.values = Window(window), Window(window), Window(window)
        self.ping_clock = {}                # device -> its clock compared with ours, from its last ping
        self.addresses = Window(window)
        self.lines = {}                     # (device, header line, DNS name or rest of a question) -> when first sent
        self.unfinished = {}                # connection -> (time, start of a request whose end has not come yet)

    def normal_ping(self, src, payload, t, per_minute):
        """True for an ordinary Linux ping: standard filler, a time that ticks like a real clock, normal speed."""
        if len(payload) < 24 or payload[16:] != PING_FILLER[16:len(payload)]:
            return False
        sec, usec = struct.unpack("<QQ", payload[:16])
        offset = t - sec - usec / 1e6
        before, self.ping_clock[src] = self.ping_clock.get(src), offset
        return (usec < 1e6 and before is not None and abs(offset - before) <= PING_CLOCK_JUMP
                and per_minute <= PINGS_PER_MINUTE)

    def event(self, frame, t):
        """Turns one Ethernet frame into an Event, or None if it is not interesting."""
        if len(frame) < 34 or frame[12:14] != b"\x08\x00":
            return None
        ip = frame[14:]
        ihl, total, proto = (ip[0] & 15) * 4, struct.unpack("!H", ip[2:4])[0], ip[9]
        if struct.unpack("!H", ip[6:8])[0] & 0x1FFF:        # later piece of a fragmented packet
            return None
        if proto not in (1, 6, 17) or ipaddress.ip_address(ip[12:16]) not in self.lan:
            return None
        src, dst, body = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20]), ip[ihl:total]

        if proto == 17 and len(body) > 8 and struct.unpack("!H", body[2:4])[0] == 53:
            question = dns_question(body[8:])
            if question is None:    # a client only sends questions to port 53: this is something else (raw tunnel)
                return Event(src, "dns", "not a DNS question", None, f"{dst} port-53-not-dns", body[8:])
            labels = question[0]
            if NOT_TEXT.search(b"".join(labels)):
                domain = split_domain(b".".join(labels).decode("latin-1").lower())[0]
                if NOT_TEXT.search(domain.replace(".", "").encode("latin-1", "replace")):
                    domain = "names-not-text"
                return Event(src, "dns", "DNS name that is not text", None, f"{dst} {domain}", b".".join(labels))
            as_sent = b".".join(labels).decode()
            name = as_sent.lower()
            domain, sub = split_domain(name)
            text = "".join(sub)
            letters = [c for c in text if c.isalpha()]
            features = [len(name), len(sub), max(map(len, sub), default=0), entropy(text),
                        ratio(sum(c.isdigit() for c in text), len(text)),
                        ratio(sum(c in VOWELS for c in letters), len(letters)),
                        self.names.add((src, dst, domain), t, name)]
            content, end = "".join(as_sent.split(".")[:len(sub)]), as_sent[-len(domain):]
            return Event(src, "dns", name, features, f"{dst} {domain}", content + (end if end != domain else ""))

        if proto == 1 and len(body) >= 8 and body[0] == 8:
            payload = body[8:]
            features = [len(payload), entropy(payload),
                        ratio(sum(32 <= b < 127 for b in payload), len(payload)),
                        self.pings.add((src, dst), t, t)]
            # Linux puts the time in the first 16 bytes, so every ping would look like new content
            content = payload[16:] if self.normal_ping(src, payload, t, features[3]) else payload
            return Event(src, "icmp", f"ping {len(payload)} bytes", features, f"{dst} icmp", content)

        if proto == 6 and len(body) >= 20 and struct.unpack("!H", body[2:4])[0] == 80:
            request = body[(body[12] >> 4) * 4:]
            if not request.startswith((b"GET ", b"POST ", b"HEAD ")):
                return None
            pairs = list(cookies(request))
            longest = max((v for _, v in pairs), key=len, default="")
            churn = max([self.values.add((src, dst, n), t, v) for n, v in pairs], default=0)
            features = [len(pairs), sum(len(v) for _, v in pairs), len(longest), entropy(longest), churn]
            item = request.split(b"\r\n", 1)[0].decode(errors="replace")
            return Event(src, "http", item, features, f"{dst} http", "".join(v for _, v in pairs))
        return None

    def events(self, frame, t):
        """All events of one frame: the one ai_detector.py also sees, and the rest of a DNS or web request."""
        first = self.event(frame, t)
        return ([first] if first else []) + self.rest_of_dns(frame, first, t) + self.rest_of_web(frame, t)

    def is_new(self, device, line, t):
        """True the first time a device sends this in 24 hours."""
        if t - self.lines.get((device, line), -DAY - 1) <= DAY:
            return False
        if len(self.lines) > 20000:         # forget the older half
            self.lines = dict(list(self.lines.items())[10000:])
        self.lines[(device, line)] = t
        return True

    def rest_of_dns(self, frame, first, t):
        """Everything in a DNS question besides the letters of the name and the 2-byte number of the question."""
        if first is None or first.proto != "dns" or first.item == "not a DNS question":
            return []
        ip = frame[14:]
        data = ip[(ip[0] & 15) * 4 + 8:struct.unpack("!H", ip[2:4])[0]]
        rest = data[2:12] + data[dns_question(data)[1]:]
        new = [("new data around a DNS name", rest)] if self.is_new(first.client, rest, t) else []
        if first.features:
            new_letters = self.is_new(first.client, first.item.replace(".", ""), t)
            if self.is_new(first.client, "name " + first.item, t) and not new_letters:
                new.append(("known DNS name with the dots in other places", first.item))
        return [Event(first.client, "dns", what, None, first.dest.split()[0] + " around-dns-names", x) for what, x in new]

    def rest_of_web(self, frame, t):
        """Everything a device sends to port 80 besides the cookie values, as a list of Events."""
        found = []
        for connection, (since, data) in list(self.unfinished.items()):
            if t - since > HEAD_WAIT:               # the end never came: count what was sent
                del self.unfinished[connection]
                found.append(self.web_data(connection, data))
        if len(frame) < 54 or frame[12:14] != b"\x08\x00" or frame[23] != 6:
            return found
        ip = frame[14:]
        body = ip[(ip[0] & 15) * 4:struct.unpack("!H", ip[2:4])[0]]
        if (struct.unpack("!H", ip[6:8])[0] & 0x1FFF or len(body) < 20 or struct.unpack("!H", body[2:4])[0] != 80
                or ipaddress.ip_address(ip[12:16]) not in self.lan):
            return found
        data = body[(body[12] >> 4) * 4:]
        connection = (socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20]), body[:2])
        since, before = self.unfinished.pop(connection, (t, b"")) if data else (t, b"")
        data, joined = before + data, bool(before)
        while data:
            head, end, rest = data.partition(b"\r\n\r\n")
            if not data.startswith(WEB_START) or (not end and len(data) > HEAD_LIMIT):
                found.append(self.web_data(connection, data))       # a form, an upload, or no web request at all
                break
            if not end:
                self.unfinished[connection] = (since, data)
                break
            found += self.web_head(connection, head, t, joined)
            data = rest                                             # programs may send several requests at once
        return found

    def web_data(self, connection, data):
        return Event(connection[0], "web", "data in a web request", None, f"{connection[1]} http", data)

    def web_address(self, connection, address, t):
        parts = re.split("[/?&=]", address)
        text = "".join(parts)
        letters = [c for c in text.lower() if c.isalpha()]
        features = [len(address), len(parts), max(map(len, parts)), entropy(text),
                    ratio(sum(c.isdigit() for c in text), len(text)),
                    ratio(sum(c in VOWELS for c in letters), len(letters)),
                    self.addresses.add(connection[:2], t, address)]
        return Event(connection[0], "web", "web address", features, f"{connection[1]} http", address)

    def web_head(self, connection, head, t, joined):
        """The address and the header lines of one complete request."""
        first, *lines = head.decode("latin-1").split("\r\n")        # latin-1 keeps every byte different
        address = re.sub(r" HTTP/1\.[01]$", "", first.partition(" ")[2])
        found = [self.web_address(connection, address, t)]
        for line in lines:
            name, _, value = line.partition(":")
            if name.lower() == "cookie" and not joined:
                pairs = list(cookies(("\r\n" + line).encode("latin-1")))
                if value == " " + "; ".join(f"{n}={v}" for n, v in pairs):      # written the usual way:
                    line = "cookie names " + " ".join(n for n, _ in pairs)      # event() counts the values
            elif name.lower() == "referer" and "://" in value:                  # the address of the page before
                scheme, _, rest = value.partition("://")
                site, slash, page = rest.partition("/")
                found.append(self.web_address(connection, slash + page, t))
                line = f"{name}:{scheme}://{site}"
            if self.is_new(connection[0], line, t):
                found.append(Event(connection[0], "web", "new header line", None, f"{connection[1]} http", line))
        return found


def read_pcap(path):
    """Yields (frame, time) from a classic pcap file recorded on an Ethernet card."""
    with open(path, "rb") as f:
        head = f.read(24)
        order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}.get(head[:4])
        if order is None or struct.unpack(order + "I", head[20:24])[0] != 1:
            raise SystemExit(f"{path}: not a classic Ethernet pcap")
        while len(rec := f.read(16)) == 16:
            sec, usec, size, _ = struct.unpack(order + "IIII", rec)
            yield f.read(size), sec + usec / 1e6


def read_live(iface):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)       # the kernel notes when each packet arrived
    sock.bind((iface, 0))
    while True:
        frame, extra, _, addr = sock.recvmsg(65535, 64)
        if addr[2] != PACKET_OUTGOING:
            sec, nsec = struct.unpack("qq", extra[0][2][:16]) if extra else (time.time(), 0)
            yield frame, sec + nsec / 1e9


# ---------- the AI model, without scikit-learn ----------

class LOF:
    """Local Outlier Factor scoring, same maths as sklearn's LocalOutlierFactor(novelty=True)."""

    def __init__(self, m):
        self.__dict__.update(m)
        self.cache = {}

    def score(self, features):
        key = tuple(features)
        if key not in self.cache:
            if len(self.cache) > 5000:
                self.cache.clear()
            self.cache[key] = self._score(features)
        return self.cache[key]

    def _score(self, features):
        x = [((math.log2(1 + v) if is_log else v) - m) / s
             for v, is_log, m, s in zip(features, self.log, self.mean, self.scale)]
        nearest = sorted((math.dist(x, p), i) for i, p in enumerate(self.points))[:self.k]
        reach = sum(max(d, self.k_distance[i]) for d, i in nearest) / self.k
        own_density = 1.0 / (reach + 1e-10)
        return sum(self.density[i] for _, i in nearest) / self.k / own_density


# ---------- leak budgets ----------

class Budget:
    """New unusual bytes per key inside 24 hours."""

    def __init__(self, limit):
        self.limit = limit
        self.history = collections.defaultdict(collections.deque)
        self.total = collections.Counter()

    def used(self, key, t):
        dq = self.history[key]
        while dq and t - dq[0][0] > DAY:
            self.total[key] -= dq.popleft()[1]
        return self.total[key]

    def add(self, key, t, size):
        """Returns True the moment this key passes its limit."""
        before = self.used(key, t)
        self.history[key].append((t, size))
        self.total[key] += size
        return before <= self.limit < before + size


class Guard:
    def __init__(self, model, dest_budget, device_budget):
        self.models = {p: LOF(m) for p, m in model["protocols"].items()}
        self.dest, self.device = Budget(dest_budget), Budget(device_budget)
        self.seen = {}                      # content already counted -> time

    def check(self, e, t):
        """Returns (score, unusual?, [alerts])."""
        model = self.models.get(e.proto)
        if model is None:
            return None, False, []
        score = math.inf if e.features is None else model.score(e.features)
        if score <= model.threshold:
            return score, False, []
        key = (e.client, e.dest, hash(e.content))       # the hash, so a big upload does not fill the memory
        if t - self.seen.get(key, -DAY - 1) <= DAY:
            return score, True, []
        self.seen[key] = t
        if len(self.seen) > 50000:          # forget content older than a day
            self.seen = {k: s for k, s in self.seen.items() if t - s <= DAY}
        alerts = []
        for name, budget, budget_key in (("destination", self.dest, (e.client, e.dest)),
                                         ("device", self.device, e.client)):
            if budget.add(budget_key, t, len(e.content)):
                alerts.append({"client": e.client, "budget": name, "limit_bytes": budget.limit,
                               "counted_bytes": budget.total[budget_key], "destination": e.dest,
                               "seconds_since_first_unusual": round(t - budget.history[budget_key][0][0], 3)})
        return score, True, alerts

    def over_limit(self, e, t):
        """Name of the budget this event's device has already used up, or None."""
        if self.dest.used((e.client, e.dest), t) > self.dest.limit:
            return "destination"
        return "device" if self.device.used(e.client, t) > self.device.limit else None


# ---------- blocking ----------

# "uploads" is the upload limit. A big packet to port 80 counts as upload data, unless it starts like an
# ordinary request: with GET or HEAD (up to 8192 bytes, programs may send several at once) or with POST
# (up to 2100 bytes). The router may join packets, that is why they can be bigger than 1500 bytes.
NFT_SETUP = """
table inet leakguard {}
delete table inet leakguard
table inet leakguard {
  set blocked { type ipv4_addr; flags timeout; }
  set uploads { type ipv4_addr . ipv4_addr; size 4096; flags dynamic,timeout; timeout 1m; }
  chain forward {
    type filter hook forward priority -5; policy accept;
    ip saddr @blocked counter drop
    ip saddr LAN meta l4proto tcp ct original proto-dst 80 ip length > 640 @ih,0,32 . ip length != { 0x47455420 . 0-8192, 0x48454144 . 0-8192, 0x504f5354 . 0-2100 } add @uploads { ip saddr . ip daddr quota over LIMIT bytes } counter drop
  }
  chain input { type filter hook input priority -5; policy accept; ip saddr @blocked udp dport 53 counter drop; }
}
"""


def nft(text):
    subprocess.run(["nft", "-f", "-"], input=text, text=True, check=True)


def stop(*_):
    raise KeyboardInterrupt


def memory_kb():
    try:
        with open("/proc/self/status") as f:
            return next(int(line.split()[1]) for line in f if line.startswith("VmHWM"))
    except (OSError, StopIteration):
        return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = ap.add_mutually_exclusive_group(required=True)
    source.add_argument("--iface", help="watch this network card live (br-lan on OpenWrt)")
    source.add_argument("--pcap", help="read a recording instead")
    ap.add_argument("--lan", required=True, help="devices to watch, for example 10.10.10.0/24")
    ap.add_argument("--model", default="model.json")
    ap.add_argument("--dest-budget", type=int, default=4096)
    ap.add_argument("--device-budget", type=int, default=16384)
    ap.add_argument("--block", action="store_true", help="drop all forwarded traffic of a device after an alert")
    ap.add_argument("--block-seconds", type=int, default=3600)
    ap.add_argument("--log", help="write every event to this CSV file")
    args = ap.parse_args()
    if args.block and args.pcap:
        ap.error("--block only works with --iface")

    with open(args.model) as f:
        model = json.load(f)
    if "web" not in model["protocols"]:
        raise SystemExit(f"{args.model} has no model for web addresses: run export_model.py again")
    signal.signal(signal.SIGTERM, stop)          # "kill" also prints the totals and closes the log
    guard, extractor = Guard(model, args.dest_budget, args.device_budget), Extractor(args.lan, model["window"])
    if args.block:
        nft(NFT_SETUP.replace("LAN", args.lan).replace("LIMIT", str(args.dest_budget)))
        nft("add element inet leakguard blocked { 192.0.2.1 timeout 1s }\n")   # warm-up: the first call is slow
    log_file = open(args.log, "w", newline="") if args.log else None
    log = csv.writer(log_file) if log_file else None
    if log:
        log.writerow(["time_s", "client", "protocol", "destination", "lof_score", "unusual",
                      "destination_bytes", "device_bytes", "alert"])

    print(f"LeakGuard watching {args.iface or args.pcap}, devices {args.lan}, "
          f"limits {args.dest_budget} B per destination and {args.device_budget} B per device, "
          f"blocking {'ON' if args.block else 'off'}", flush=True)
    first, packets, events, unusual_events, alerts_total = None, 0, 0, 0, 0
    blocked_until = {}
    try:
        for frame, t in (read_live(args.iface) if args.iface else read_pcap(args.pcap)):
            if first is None and frame[12:14] == b"\x08\x00":     # clock starts at the first IP packet
                first = t
            packets += 1
            for e in extractor.events(frame, t):
                events += 1
                score, unusual, alerts = guard.check(e, t)
                unusual_events += unusual
                if args.block and unusual and not alerts and t >= blocked_until.get(e.client, math.inf):
                    over = guard.over_limit(e, t)       # the block ran out but the device still leaks: block again
                    if over:
                        alerts = [{"client": e.client, "budget": over, "repeat": True, "destination": e.dest}]
                for a in alerts:
                    alerts_total += 1
                    if args.block:
                        start = time.time()
                        nft(f"add element inet leakguard blocked {{ {a['client']} timeout {args.block_seconds}s }}\n")
                        blocked_until[a["client"]] = t + args.block_seconds
                        a = {**a, "block_call_ms": round(1000 * (time.time() - start), 2),
                             "packet_to_block_ms": round(1000 * (time.time() - t), 2)}
                    a = {"time_s": round(t - first, 3), "action": "BLOCKED" if args.block else "alert", **a}
                    print("ALERT " + json.dumps(a), flush=True)
                if log:
                    log.writerow([round(t - first, 3), e.client, e.proto, e.dest,
                                  "" if score is None else round(score, 3), int(unusual),
                                  guard.dest.total[(e.client, e.dest)], guard.device.total[e.client],
                                  " ".join(a["budget"] for a in alerts)])
                    if args.iface:
                        log_file.flush()
    except KeyboardInterrupt:
        pass
    finally:
        if log_file:
            log_file.close()
    print(f"packets {packets}, events {events}, unusual {unusual_events}, alerts {alerts_total}, "
          f"cpu {time.process_time():.2f} s, memory {memory_kb() / 1024:.0f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
