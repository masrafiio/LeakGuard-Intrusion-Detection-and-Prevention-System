#!/usr/bin/env python3
"""Shows what LeakGuard catches and what it cannot see. Made-up packets with random data are given to
router_guard.py, and the script prints how much was sent before the first alert (or that no alert came).

Nothing is sent over the network. Needs only router_guard.py and model.json:
    python3 test_blind_spots.py
"""
import base64
import json
import random
import socket
import struct

import router_guard as rg

RND = random.Random(496)
PACKETS, SIZE = 100, 600            # 100 messages with 600 bytes of hidden data each
WORDS = "news image page linux data update music sport video house table river paper green light".split()


def ip(proto, body, src="10.10.10.10", fragment=0):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 7, fragment, 64, proto, 0,
                       socket.inet_aton(src), socket.inet_aton("9.9.9.9"))
    return b"\0" * 12 + b"\x08\x00" + head + body


def web(request, port=80, src="10.10.10.10"):
    request = request.encode("latin-1") if isinstance(request, str) else request
    return ip(6, struct.pack("!HHIIBBHHH", 40000, port, 1, 1, 0x50, 0x18, 8192, 0, 0) + request, src)


def data(size=SIZE):
    return base64.urlsafe_b64encode(RND.randbytes(size)).decode()


def bits(size, zero, one):
    """The data written with two characters only, for example spaces and tabs."""
    return "".join(one if byte >> i & 1 else zero for byte in RND.randbytes(size) for i in range(8))


def high_bytes(size):
    """The data written with bytes that are not valid text (6 bits in each)."""
    return "".join(chr(0x80 | RND.randrange(64)) for _ in range(size * 8 // 6))


def pieces(packet_proto, body, size=1480):
    """One packet cut into the pieces that fit on the network."""
    return [ip(packet_proto, body[i:i + size], fragment=(0x2000 if i + size < len(body) else 0) | i // 8)
            for i in range(0, len(body), size)]


def big_ping():
    return pieces(1, struct.pack("!BBHHH", 8, 0, 0, 1, 1) + RND.randbytes(60000))


def dns(name, extra=b"", kind=b"\0\x01\0\x01", number=1):
    """A DNS question. The name is a text, or a list of labels in bytes."""
    labels = name.encode().split(b".") if isinstance(name, str) else name
    body = (struct.pack("!HHHHHH", number, 0x100, 1, 0, 0, int(bool(extra)))
            + b"".join(bytes([len(label)]) + label for label in labels) + b"\0" + kind + extra)
    return ip(17, struct.pack("!HHHH", 40000, 53, 8 + len(body), 0) + body)


def option(value, number=65001):
    """An extra option (EDNS) behind the question."""
    return b"\0" + struct.pack("!HHIHHH", 41, 4096, 0, len(value) + 4, number, len(value)) + value


def capitals(name):
    return "".join(c.upper() if RND.random() < 0.5 else c for c in name)


def other_dots(letters):
    """The same letters every time, cut into labels at random places."""
    return "".join(c + ("." if RND.random() < 0.3 else "") for c in letters) + ".lab.com"


def lookups(make, count=PACKETS):
    return [[dns(*make())] for _ in range(count)]


def package():
    """An address like those of Kali's software server. The choice of words and numbers carries about 3 bytes."""
    a, b, c = (RND.choice(WORDS) for _ in range(3))
    return f"/kali/pool/main/{a[0]}/{a}/{b}-{c}_{RND.randrange(10)}.{RND.randrange(10)}.{RND.randrange(10)}_amd64.deb"


def many(make, count=PACKETS):
    return [[web(make())] for _ in range(count)]


GET = "GET / HTTP/1.1\r\n"
CAUGHT = [       # name, hidden bytes per message, list of messages (each a list of packets)
    ("cookie", SIZE, many(lambda: f"{GET}Cookie: _ga={data()}\r\n\r\n")),
    ("web address", SIZE, many(lambda: f"GET /news?q={data()} HTTP/1.1\r\n\r\n")),
    ("web address, 30 bytes at a time", 30, many(lambda: f"GET /news?q={data(30)} HTTP/1.1\r\n\r\n", 2000)),
    ("another header", SIZE, many(lambda: f"{GET}User-Agent: {data()}\r\n\r\n")),
    ("another header, 6 bytes at a time", 6, many(lambda: f"{GET}X-Id: {data(6)}\r\n\r\n", 2000)),
    ("the name of a header", SIZE, many(lambda: f"{GET}{data()}: 1\r\n\r\n")),
    ("the name of a cookie", SIZE, many(lambda: f"{GET}Cookie: {data()}=1\r\n\r\n")),
    ("the page before (referer)", SIZE, many(lambda: f"{GET}Referer: http://a.com/{data()}\r\n\r\n")),
    ("the site of the page before", SIZE, many(lambda: f"{GET}Referer: http://{data()}/\r\n\r\n")),
    ("in front of :// in the referer", SIZE, many(lambda: f"{GET}Referer: {data()}://a.com/\r\n\r\n")),
    ("form (POST)", SIZE, many(lambda: f"POST /form HTTP/1.1\r\n\r\ntext={data()}")),
    ("form, 6 bytes at a time", 6, many(lambda: f"POST /form HTTP/1.1\r\n\r\n{data(6)}", 2000)),
    ("upload of 1,400 bytes per packet", 1400, [[web(RND.randbytes(1400))] for _ in range(PACKETS)]),
    ("other request type (PUT)", SIZE, many(lambda: f"PUT /{data()} HTTP/1.1\r\n\r\n")),
    ("header split over two packets", SIZE,
     [[web(f"{GET}X-Id: "), web(f"{data()}\r\n\r\n")] for _ in range(PACKETS)]),
    ("cookie split over two packets", SIZE,
     [[web(f"{GET}Coo"), web(f"kie: _ga={data()}\r\n\r\n")] for _ in range(PACKETS)]),
    ("request that never ends", SIZE, many(lambda: f"{GET}X-Id: {data()}")),
    ("second request in the same packet", SIZE,
     many(lambda: f"{GET}\r\nGET /{data()} HTTP/1.1\r\n\r\n")),
    ("spaces and tabs after a cookie", 60, many(lambda: f"{GET}Cookie: a=1{bits(60, ' ', chr(9))}\r\n\r\n", 500)),
    ("spaces and tabs after the referer", 60,
     many(lambda: f"{GET}Referer: http://a.com/{bits(60, ' ', chr(9))}\r\n\r\n", 500)),
    ("bytes that are not text, in a header", 60, many(lambda: f"{GET}X-Id: {high_bytes(60)}\r\n\r\n", 500)),
    ("bytes that are not text, in a cookie", 60, many(lambda: f"{GET}Cookie: a={high_bytes(60)}\r\n\r\n", 500)),
    ("DNS name", 30, lookups(lambda: [base64.b32encode(RND.randbytes(30)).decode().lower() + ".lab.com"], 500)),
    ("DNS name of bytes that are not text", 45, lookups(lambda: [[high_bytes(45).encode("latin-1"), b"lab", b"com"]], 500)),
    ("DNS name of bytes that are not text, 3 bytes each", 3,
     lookups(lambda: [[high_bytes(3).encode("latin-1"), b"lab", b"com"]], 3000)),
    ("bytes that are not text, in the domain", 45, lookups(lambda: [[b"www", high_bytes(45).encode("latin-1"), b"com"]], 500)),
    ("dots inside a part of a DNS name", 8, lookups(lambda: [[bits(6, ".", "a").encode(), b"lab", b"com"]], 3000)),
    ("behind the DNS name", 400, lookups(lambda: ["www.example.com", option(RND.randbytes(400))], 500)),
    ("behind the DNS name, 4 bytes each", 4, lookups(lambda: ["www.example.com", option(RND.randbytes(4))], 3000)),
    ("type and class of a DNS question", 4, lookups(lambda: ["www.example.com", b"", RND.randbytes(4)], 3000)),
    ("second name in the same DNS question", 45, lookups(lambda: ["www.example.com", b"\x3c" + data(45).encode()], 500)),
    ("capitals in a long DNS name", 15, lookups(lambda: [capitals("longnames" * 6) + "." + capitals("longnames" * 6) + ".lab.com"], 3000)),
    ("capitals in a long domain", 7, lookups(lambda: ["www." + capitals("longnames" * 6) + ".com"], 3000)),
    ("dots in other places of a DNS name", 9, lookups(lambda: [other_dots("abcdefghij" * 8)], 3000)),
]
GAPS = [
    ("web address, 6 bytes at a time", 6, many(lambda: f"GET /news/{data(6)} HTTP/1.1\r\n\r\n", 5000)),
    ("web address that looks like a software package", 3, many(lambda: f"GET {package()} HTTP/1.1\r\n\r\n", 5000)),
    ("cookie on port 8080", SIZE,
     [[web(f"{GET}Cookie: _ga={data()}\r\n\r\n", port=8080)] for _ in range(PACKETS)]),
    ("cookie, new device address every 4 requests", SIZE,
     [[web(f"{GET}Cookie: _ga={data()}\r\n\r\n", src=f"10.10.10.{20 + i // 4}")] for i in range(PACKETS)]),
    ("IPv6", SIZE, [[b"\0" * 12 + b"\x86\xdd\x60" + bytes(39) + RND.randbytes(SIZE)] for _ in range(PACKETS)]),
    ("pings of 60,000 bytes, sent in pieces", 60000, [big_ping() for _ in range(5)]),
    ("form of 60,000 bytes, sent in IP pieces", 60000,
     [pieces(6, web(b"text=" + RND.randbytes(60000))[34:]) for _ in range(5)]),
    ("DNS name of 4 real words", 2, lookups(lambda: [".".join(RND.choice(WORDS) for _ in range(4)) + ".com"], 3000)),
    ("capitals in a short DNS name", 1, lookups(lambda: [capitals("www.example.com")], 5000)),
    ("the 2-byte number of a DNS question", 2,
     lookups(lambda: ["www.example.com", b"", b"\0\x01\0\x01", RND.randrange(65536)], 5000)),
]


def play(model, size, messages):
    """Bytes sent when the first alert came, or None."""
    extractor, guard = rg.Extractor("10.10.10.0/24", model["window"]), rg.Guard(model, 4096, 16384)
    for n, packets in enumerate(messages, 1):
        t = 1.8e9 + 2 * n
        if any([guard.check(e, t)[2] for p in packets for e in extractor.events(p, t)]):
            return size * n
    return None


def main():
    with open("model.json") as f:
        model = json.load(f)
    missed = 0
    for title, cases in (("LeakGuard must catch these", CAUGHT), ("known gaps", GAPS)):
        print(f"{title + ': data hidden in':<56} result")
        for name, size, messages in cases:
            sent = play(model, size, messages)
            missed += cases is CAUGHT and sent is None
            print(f"  {name:<54} " + (f"alert after {sent:,} B" if sent else f"NO ALERT, all {size * len(messages):,} B got past"))
        print()
    print("PASS" if not missed else f"FAIL: {missed} not caught")
    return 1 if missed else 0


if __name__ == "__main__":
    raise SystemExit(main())
