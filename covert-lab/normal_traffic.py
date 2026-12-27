#!/usr/bin/env python3
"""Generates ordinary traffic to the receiver: normal DNS lookups, standard pings and normal
web browsing (with a cookie that stays the same, like a real browser).
It is recorded like the attacks so the detector's false-alarm rate can be measured.

Run on the INSIDER VM:
    sudo python3 normal_traffic.py --receiver 192.168.232.148
"""
import argparse
import random
import socket
import subprocess
import time
import urllib.request

from scapy.all import DNS, DNSQR

DOMAINS = [
    "google.com", "www.youtube.com", "www.facebook.com", "web.whatsapp.com", "www.instagram.com",
    "www.tiktok.com", "x.com", "www.reddit.com", "github.com", "stackoverflow.com", "www.wikipedia.org",
    "mail.google.com", "drive.google.com", "docs.google.com", "classroom.google.com", "meet.google.com",
    "www.bracu.ac.bd", "usis.bracu.ac.bd", "www.prothomalo.com", "www.thedailystar.net", "www.daraz.com.bd",
    "www.bkash.com", "www.netflix.com", "open.spotify.com", "discord.com", "cdn.discordapp.com",
    "fonts.googleapis.com", "fonts.gstatic.com", "ajax.googleapis.com", "cdn.jsdelivr.net",
    "cdnjs.cloudflare.com", "www.linkedin.com", "www.amazon.com", "www.microsoft.com",
    "login.microsoftonline.com", "outlook.office.com", "teams.microsoft.com", "zoom.us", "www.chess.com",
    "store.steampowered.com", "www.twitch.tv", "i.ytimg.com", "scontent.xx.fbcdn.net", "static.xx.fbcdn.net",
]
PAGES = ["/", "/news", "/news?page=2", "/notice", "/events", "/login", "/about", "/contact", "/library", "/results"]
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
COOKIE = "_ga=GA1.2.1938475610.1734870000; sessionid=9f2c4e7a1b3d5f60"


def dns_lookups(receiver, count):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2)
    for _ in range(count):
        name = random.choice(DOMAINS)
        query = DNS(id=random.randint(0, 65535), rd=1, qd=DNSQR(qname=name, qtype="A"))
        sock.sendto(bytes(query), (receiver, 53))
        try:
            sock.recvfrom(512)
        except socket.timeout:
            pass
        time.sleep(random.uniform(0.1, 1.0))


def pings(receiver, count):
    subprocess.run(["ping", "-c", str(count), receiver], stdout=subprocess.DEVNULL, check=False)


def browse(receiver, count):
    for _ in range(count):
        request = urllib.request.Request(f"http://{receiver}{random.choice(PAGES)}",
                                         headers={"User-Agent": USER_AGENT, "Cookie": COOKIE})
        try:
            urllib.request.urlopen(request, timeout=3).read()
        except OSError:
            pass
        time.sleep(random.uniform(0.3, 2.0))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--receiver", required=True)
    ap.add_argument("--rounds", type=int, default=3)
    args = ap.parse_args()

    for i in range(args.rounds):
        print(f"normal traffic round {i + 1}/{args.rounds}")
        dns_lookups(args.receiver, 30)
        pings(args.receiver, 10)
        browse(args.receiver, 15)
    print("normal traffic done")


if __name__ == "__main__":
    main()
