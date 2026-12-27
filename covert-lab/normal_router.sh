#!/usr/bin/env bash
# Innocent traffic through the router, to see whether LeakGuard blocks a normal user by mistake.
#   1. Firefox opens real websites (their pages load many other domains, like real browsing)
#   2. ordinary pings to public servers
#   3. plain-HTTP requests with cookies that stay the same, like a real browser
#   4. the lab's own normal traffic to the receiver (normal_traffic.py)
#
# Run on the INSIDER VM while router_guard.py --block runs on the router:
#     bash normal_router.sh <receiver-ip>
set -u
R="${1:?usage: bash normal_router.sh <receiver-ip>}"
SITES="www.wikipedia.org www.bracu.ac.bd www.prothomalo.com www.thedailystar.net www.bbc.com www.cnn.com
www.github.com stackoverflow.com www.reddit.com www.youtube.com www.microsoft.com www.apple.com www.amazon.com
www.daraz.com.bd www.imdb.com www.nytimes.com www.theguardian.com www.espn.com www.espncricinfo.com
www.mozilla.org www.python.org www.kali.org www.ubuntu.com www.cloudflare.com www.adobe.com www.netflix.com
www.spotify.com www.linkedin.com www.twitch.tv www.booking.com"
PLAIN="http://neverssl.com/ http://example.com/ http://httpforever.com/ http://detectportal.firefox.com/success.txt"
PROFILE=$(mktemp -d)
start=$(date +%s)

echo "opening websites in Firefox"
n=0; ok=0
for s in $SITES; do
  n=$((n + 1))
  if timeout 14 firefox --headless --no-remote --profile "$PROFILE" --window-size 1280,2000 \
       --screenshot "$PROFILE/shot.png" "https://$s/" >/dev/null 2>&1 && [ -s "$PROFILE/shot.png" ]; then ok=$((ok + 1)); fi
  rm -f "$PROFILE/shot.png"
done
echo "websites opened: $ok of $n"

echo "pings"
sent=0; got=0
for h in 1.1.1.1 8.8.8.8 9.9.9.9 www.google.com www.cloudflare.com www.bracu.ac.bd; do
  out=$(ping -4 -c 10 -i 0.3 -W 1 "$h" 2>/dev/null | grep "packets transmitted")
  sent=$((sent + 10)); got=$((got + $(echo "$out" | sed -E 's/.*, ([0-9]+) received.*/\1/;t;s/.*/0/')))
done
echo "ping replies: $got of $sent"

echo "plain web pages with cookies"
w=0; wok=0
for i in $(seq 1 10); do
  for u in $PLAIN; do
    w=$((w + 1))
    curl -s -m 5 -o /dev/null -A "Mozilla/5.0 (X11; Linux x86_64)" -b "_ga=GA1.2.1938475610.1734870000; theme=dark; lang=en" "$u" && wok=$((wok + 1))
  done
done
echo "plain web pages opened: $wok of $w"

echo "lab normal traffic"
python3 "$(dirname "$0")/normal_traffic.py" --receiver "$R" --rounds 1
if curl -s -m 5 -o /dev/null "http://$R/"; then echo "still connected at the end: YES"; else echo "still connected at the end: NO"; fi
echo "took $(( $(date +%s) - start )) s"
rm -rf "$PROFILE"
