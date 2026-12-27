# 3. The attack

Previous: [Lab setup](02-lab-setup.md) | [Main page](../README.md) | Next: [The detectors](04-detectors.md)

Scripts: `make_secret.py`, `exfil.py` (sender), `receiver.py` (receiver), `router_attack.py` (sender for the router part).

## The secret file

`make_secret.py` writes a table of made-up students: ID, name, CGPA, phone and email. The same seed (496) always gives the
same file, so its hash can be checked later.

| File | Rows | Size | Used for | SHA-256 starts with |
|---|---|---|---|---|
| `secret.csv` | 150 | 9,943 B | All normal runs | `a334149f14a2ff83` |
| `secret-small.csv` | 30 | 1,979 B | Stealth run, to keep it short | `09e82ac115d51fcd` |
| `secret-1mb.csv` | 15,000 | 1,025,367 B | Router part | `96c20dff5c906bdf` |

Create the files on Linux. On Windows the line endings differ, so the size and hash do not match.

## How a run works

1. The sender cuts the file into chunks.
2. It sends a **start** message with the number of chunks and the name of the run.
3. It sends each chunk with its number, and waits for the normal answer (a DNS reply, a ping reply or a web page). With no
   answer it tries again, up to 3 times in total, then gives up.
4. It sends an **end** message.
5. The receiver joins the chunks, saves the file, and logs its SHA-256 and the number of missing chunks to
   `received/log.csv`.

Waiting for an answer to every message is why no chunk was lost.

## Channel 1: DNS

The data is a subdomain in a lookup for `cdn-update.lab`. The receiver acts as the DNS server and reads the name. It answers
every lookup with 10.20.30.40, like a normal server would.

| Message | Name that is looked up |
|---|---|
| Start | `s285.dns-fast.cdn-update.lab` (285 chunks, run "dns-fast") |
| Data | `0-on2hkzdfnz2f62le....dns-fast.cdn-update.lab` (chunk 0) |
| End | `end.dns-fast.cdn-update.lab` |

The data is written in **base32**, because DNS names do not keep the difference between capital and small letters. Base32
makes the text 1.6 times longer: 35 bytes become 56 characters. One part of a DNS name can hold 63 characters at most, so
35 bytes is close to the limit.

## Channel 2: ping (ICMP)

Every ping carries filler bytes that nobody looks at. The sender replaces them.

| Message | Ping content |
|---|---|
| Start | `STRT` + number of chunks (4 bytes) + run name |
| Data | `DATA` + chunk number (4 bytes) + file bytes |
| End | `END!` + run name |

The bytes go in as they are, so nothing gets longer. In the slow setting each ping holds 48 + 8 = 56 bytes, the same size as
a normal Linux ping. The receiver only listens. Its operating system sends the ping replies by itself.

## Channel 3: web cookie (HTTP)

The data is a cookie value in an ordinary page request. The cookie names `_ga` and `_gid` are the ones Google Analytics uses.

| Message | Cookie |
|---|---|
| Start | `_gid=S.17.http-fast` |
| Data | `_ga=GA1.2.0.<data>` (chunk 0), while asking for `/news?page=1` |
| End | `_gid=E.http-fast` |

The data is written in **base64**, which makes it 1.33 times longer. The receiver answers with a small "Campus News" page.
Our tool uses plain HTTP. Over HTTPS the same trick would work for the thief, but no detector here could see the cookie.

## Speeds

| Channel | Setting | File bytes per message | Average pause | Messages for one file |
|---|---|---|---|---|
| DNS | fast | 35 | none | 287 |
| DNS | slow | 15 | 1 s | 665 |
| DNS | stealth | 15 | 4 s | 134 (2 KB file) |
| Ping | fast | 1,000 | none | 12 |
| Ping | slow | 48 | 1 s | 210 |
| Web | fast | 600 | none | 19 |
| Web | slow | 60 | 1 s | 168 |

- Each pause is random, between half and one and a half times the average, so the timing does not look like a machine.
- **Stealth** was designed after detector v2, to beat it. v2 needs more than 20 odd names in 60 seconds. Stealth sends about 15.

## Attacks through the router

`router_attack.py` uses the same senders, with two differences:

- It counts how many chunks were answered before the router cut the insider off. That gives the number of bytes that got
  out.
- It sends pings through the normal ping socket and not through Scapy. This needs no root and is much faster: the 10 KB file
  takes about 0.01 seconds, against 0.5 seconds in the recordings. **The ping speeds of Part 1 and Part 2 can therefore not be
  compared.** The Part 1 number measures Scapy more than it measures ping.

**Splitting over domains.** With `--domains 10` the lookups take turns over `cdn-update-1.lab` to `cdn-update-10.lab`. Each
domain then gets only a tenth of the data. This tests a thief who knows about the 4 KB limit per destination.

**Other places in a web request.** With `--carrier` the web theft puts the data somewhere else than in the cookie:

| `--carrier` | Where the data goes |
|---|---|
| `cookie` | as in Part 1 |
| `address` | `GET /search?id=0&q=<data>` |
| `header` | a header line, `X-Client-Data: 0.<data>` |
| `form` | `POST /feedback` with `id=0&text=<data>` |
| `upload` | the whole file in one POST request, not written as text, so nothing gets longer |

The first four send the same pieces with the same pauses as the cookie theft. For `upload`, the sender counts how many bytes the receiver's
computer confirmed.

**Other places in a DNS question.** The DNS theft has two more places. They send the same pieces with the same pauses:

| `--carrier` | Where the data goes |
|---|---|
| `name` | as in Part 1 |
| `bytes` | in the name, but written as bytes that are not letters or digits. The number of the piece is written that way too |
| `behind` | the name is always the harmless `www.cdn-update.lab`. The data stands behind it, in an extra option of the question that no server reads |

## iodine

iodine is a public program that carries normal internet traffic inside DNS. It was written by others, so it checks that
LeakGuard does not only catch our own tool. It has two modes:

- **DNS mode:** every packet is a real DNS question.
- **Raw mode:** its own packets are sent to UDP port 53, without being DNS at all. iodine picks this by itself when it can
  reach its server directly.
