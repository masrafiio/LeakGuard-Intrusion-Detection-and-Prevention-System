# 12. Glossary, A to Z

Previous: [History and decisions](11-history.md) | [Main page](../README.md)

| Word | Meaning |
|---|---|
| **AI model** | Here: a small program that learned from examples of normal traffic. Not a chatbot |
| **Alert** | A message from a detector that something looks wrong |
| **Base32, base64** | Ways to write any data with ordinary letters and digits. Base32 uses one letter case only, so it works in DNS names. Base64 is shorter and needs both cases |
| **Baseline** | The existing solution you compare your own with. Here: Suricata |
| **Blind spot** | Traffic a detector does not look at |
| **br-lan** | The name OpenWrt gives to the inside network of the router |
| **Budget** | See leak budget |
| **Burst** | Many events in a short time |
| **Channel** | The kind of traffic that carries the hidden data: DNS, ping or web |
| **Checksum** | A control number in a packet that shows whether it was damaged on the way |
| **Chunk** | One piece of the file, sent in one message |
| **Cookie** | A small text a browser sends with every web request |
| **Covert channel** | A way to send data through something that was not made for carrying it |
| **Cross-validation** | Splitting data into parts so that nothing is judged by a model that already saw it |
| **DHCP** | Gives computers their network address automatically |
| **DNS** | Turns names like `example.com` into network addresses |
| **EDNS option** | Extra data that may stand behind the name in a DNS question. Our `behind` theft uses it |
| **Entropy** | A number for how random a text looks |
| **ET Open** | Emerging Threats Open, the free rule set for Suricata |
| **Exfiltration** | Moving data out of a network without permission |
| **False alarm** | An alert about innocent traffic. Also "false positive" |
| **Feature** | One measured number of an event, for example the length of a name |
| **Form (POST)** | A web request that sends something, such as a login or an upload |
| **Gateway** | The machine that connects one network to another |
| **Hash (SHA-256)** | A fingerprint of a file. The same hash means the same file |
| **Header** | One line of extra information in a web request, for example which browser is asking |
| **HTTP, HTTPS** | How web pages are sent. HTTPS is encrypted and HTTP is not |
| **ICMP** | The protocol behind ping |
| **IDS** | Intrusion detection system: watches traffic and raises alerts |
| **Insider** | The machine, or person, inside the network that steals the data |
| **iodine** | A public tool that sends normal internet traffic through DNS |
| **Isolation Forest** | A model that finds outliers by splitting data at random. Our comparison model |
| **Kali** | A Linux system made for security testing |
| **Label** | One part of a DNS name between two dots, 63 characters at most |
| **LAN, WAN** | The inside and the outside network of a router |
| **Leak budget** | The most unusual data a destination or device may collect in 24 hours before an alert |
| **LeakGuard** | Our name for detector v3 running live on the router |
| **LOF** | Local Outlier Factor: a model that compares an event with its nearest normal neighbours |
| **Median** | The middle value when all values are sorted |
| **NAT** | The router replaces inside addresses with its own. Also the VMware network that shares the PC's internet |
| **nftables, `nft`** | The firewall in Linux and OpenWrt, and its command |
| **OpenWrt** | Free Linux software for routers |
| **Outlier** | Something far away from everything normal |
| **Packet** | One piece of network traffic |
| **Payload** | The content of a packet, without its address part |
| **pcap** | A file with recorded packets |
| **Ping** | A small packet that asks "are you there?" |
| **Port** | A number for a service on a computer: 53 is DNS, 80 is HTTP |
| **Profile** | The speed setting of an attack: fast, slow or stealth |
| **Raw mode** | iodine's faster mode, which uses port 53 without being DNS |
| **Receiver** | The machine that plays the attacker's server |
| **Replay** | Playing a recording through a detector |
| **Scapy** | A Python library for building and reading packets |
| **scikit-learn** | A Python library with ready-made models such as LOF |
| **Sensitivity test** | Repeating a test with other settings, to see how much they matter |
| **SSH** | Logging in to another machine over the network |
| **Stealth** | Our slowest setting, made to stay below the limit of v2 |
| **Subdomain** | The part of a name in front of the domain, like `mail` in `mail.example.com` |
| **Suricata** | A free, open-source IDS |
| **tcpdump** | A program that records network traffic |
| **Threshold** | The limit at which a rule fires |
| **Throughput** | How much data gets through per second |
| **Tunnel** | Carrying one kind of traffic inside another |
| **VM** | Virtual machine: a computer that runs as a program inside another computer |
| **VMnet2** | The private VMware network between the insider and the router |
| **Web address** | What a browser asks for, for example `/news?page=1` |
| **Window** | The stretch of time in which a detector counts, for example 60 seconds |
