#!/usr/bin/env bash
# Ordinary plain-HTTP traffic (port 80): software updates, small websites, searches, connection checks.
# Two separate lists, so LeakGuard is never tested on addresses it learned from:
#     bash normal_web.sh learn      recorded, and used by export_model.py to learn normal web addresses
#     bash normal_web.sh test       run live through the router with LeakGuard blocking
#
# Run on the INSIDER VM. Needs no root. To record while it runs (dumpcap needs the wireshark group):
#     dumpcap -q -i eth0 -f "tcp dst port 80" -w /tmp/learn.pcapng
# and afterwards change it to the older format that router_guard.py reads:
#     tcpdump -r /tmp/learn.pcapng -w pcaps/web/learn.pcap
set -u
SET="${1:?usage: bash normal_web.sh learn|test}"
case "$SET" in
  learn) LETTERS='^[a-k]'; COMPONENT=non-free; PACKAGES=1000
         SITES="http://info.cern.ch/ http://textfiles.com/ http://www.landley.net/"
         PAGES="http://info.cern.ch/ http://neverssl.com/ http://www.landley.net/"
         SEARCH="http://httpbin.org/get?name=" ; WORDS="weather dhaka bus python course exam" ;;
  test)  LETTERS='^[l-z]'; COMPONENT=contrib; PACKAGES=400
         SITES="http://httpforever.com/ http://deb.debian.org/debian/ http://wiby.me/"
         PAGES="http://httpforever.com/ http://wiby.me/ http://example.com/"
         SEARCH="http://frogfind.com/?q=" ; WORDS="cricket recipe linux train library music" ;;
  *) echo "learn or test?"; exit 1 ;;
esac
TMP=$(mktemp -d); cd "$TMP"; start=$(date +%s)

# 1. software: refresh one package list, then download many small packages, as a big "apt upgrade" would
mkdir -p state/lists/partial cache/archives/partial
sed "s/^Components:.*/Components: $COMPONENT/" /etc/apt/sources.list.d/*.sources > lab.sources 2>/dev/null || \
  echo "deb http://http.kali.org/kali kali-rolling $COMPONENT" > lab.list
apt-get update -qq -o Dir::State="$TMP/state" -o Dir::Cache="$TMP/cache" -o Dir::Etc::sourceparts=- \
  -o Dir::Etc::sourcelist="$(ls "$TMP"/lab.*)" 2>/dev/null
echo "package lists fetched: $(ls state/lists | grep -c Packages)"
apt-cache dumpavail | awk -v l="$LETTERS" '/^Package:/{p=$2} /^Size:/{if (p ~ l && $2 < 60000) print p}' |
  sort -u | shuf -n "$PACKAGES" > names
timeout 200 apt-get download -qq $(cat names) 2>/dev/null
echo "packages downloaded: $(ls ./*.deb 2>/dev/null | wc -l) of $(wc -l < names)"

# 2. small websites, page after page
for s in $SITES; do
  timeout 25 wget -q -r -l 2 -Q 2m --tries=1 --timeout=5 --reject 'zip,gz,iso,xz,deb,mp3,mp4,pdf' "$s" 2>/dev/null
done
echo "files from websites: $(find . -path ./state -prune -o -path ./cache -prune -o -type f ! -name '*.deb' -print | wc -l)"

# 3. pages in Firefox
for p in $PAGES; do timeout 12 firefox --headless --no-remote --profile "$TMP" --screenshot "$TMP/x.png" "$p" >/dev/null 2>&1; done

# 4. searches, and the connection checks that phones and laptops make
for w in $WORDS; do curl -s -m 5 -o /dev/null "$SEARCH$w"; done
for u in http://www.msftconnecttest.com/connecttest.txt http://connectivitycheck.gstatic.com/generate_204 http://captive.apple.com/; do
  curl -s -m 5 -o /dev/null "$u"; done
cd /; rm -rf "$TMP"
if curl -s -m 5 -o /dev/null http://example.com/; then echo "still connected at the end: YES"; else echo "still connected at the end: NO"; fi
echo "took $(( $(date +%s) - start )) s"
