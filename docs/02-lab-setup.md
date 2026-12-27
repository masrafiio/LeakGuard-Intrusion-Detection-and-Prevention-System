# 2. Lab setup

Previous: [Overview](01-overview.md) | [Main page](../README.md) | Next: [The attack](03-attack.md)

The lab was used in two layouts. Part 1 recorded the attacks with both Kali machines on one network. Part 2 put a router
between them. The lab is in the Part 2 layout now.

## Machines

| | Insider | Receiver | Router |
|---|---|---|---|
| VM name | `Kali` | `kali-receiver` | `openwrt-router` |
| System | Kali Linux Rolling | Kali Linux Rolling (clone of the insider) | OpenWrt 25.12.7, x86/64 |
| Processors | 4 | 2 | 1 |
| Memory | 8 GB in Part 1, 4 GB in Part 2 | 4 GB | 256 MB |
| Address in Part 1 | 192.168.160.130 | 192.168.160.131 | not used |
| Address in Part 2 | 10.10.10.10 | 192.168.160.131 | 10.10.10.2 inside, DHCP outside |
| User | `pugpugi` | `pugpugi` | `root`, SSH key only |

The PC runs Windows 11 with VMware Workstation 26.0.1, a Ryzen 7 7700 and 32 GB of memory.

## Networks

```
Part 1 (recordings)

  VMware NAT, 192.168.160.0/24
  insider .130  <------------------------------>  receiver .131


Part 2 (router)

  VMnet2, 10.10.10.0/24                 VMware NAT, 192.168.160.0/24
  insider .10  <--->  .2 router (DHCP)  <--->  receiver .131
                      LeakGuard watches br-lan
```

- The router's inside port is `eth0`, part of the bridge `br-lan`. The outside port is `eth1`.
- The router hides the insider's address behind its own (NAT). LeakGuard watches the inside, so it still sees which
  device sent each packet.
- The receiver and the router get their NAT addresses by DHCP, so those can change. Check with `ip -br a`.
- **Start the router VM before the insider.** Without the router, the insider has no network.

## Software

Versions seen on 26 December 2026:

| Where | Software |
|---|---|
| Insider | Python 3.14.10, Scapy 2.8.0, scikit-learn 1.9.0, NumPy 2.4.6, Matplotlib 3.10.9, Suricata 8.0.8, tcpdump 4.99.7, iodine 0.9.1, Firefox 153 ESR |
| Receiver | Python 3.14.10, Scapy 2.8.0, iodine 0.9.1 (server side) |
| Router | Python 3.13.18 (`python3-light`), nftables. LeakGuard needs nothing else |
| Windows PC | Python 3.13 for the router experiment scripts, OpenSSH client |

Suricata uses the free ET Open rules downloaded on 22 December 2026 (53,751 active rules).

## Build it from nothing

### Step 1: the two Kali machines

1. Install Kali in VMware, or use the ready-made Kali VMware image.
2. Clone it. The clone is the receiver. Give the machines different host names (`insider`, `receiver`).
3. Set both network cards to **NAT**.
4. On the insider, install what is missing and download the Suricata rules:

```bash
sudo apt update
sudo apt install -y suricata tcpdump python3-scapy python3-sklearn python3-matplotlib iodine
sudo suricata-update
```

5. Share a Windows folder with both machines (VM settings, Options, Shared Folders). Here it is `D:\kalishare`, which
   appears in Kali as `/mnt/hgfs/kalishare`. `~/share` is a link to it.
6. On each machine copy the scripts out of the shared folder, and run them from the copy:

```bash
cp -r ~/share/covert-lab ~/covert-lab
```

7. Check that the machines reach each other: `ping -c 2 <receiver address>`.

This is enough for Part 1.

### Step 2: SSH with a key (needed for Part 2)

The router scripts start programs on the machines over SSH, so they need a key that works without a password.

On Windows:

```powershell
ssh-keygen -t ed25519 -f "$HOME\.ssh\kali_lab"
```

Press Enter twice for no passphrase. Then copy the **public** file `kali_lab.pub` to the shared folder. On both Kali
machines:

```bash
mkdir -p ~/.ssh && cat ~/share/kali_lab.pub >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
sudo systemctl enable --now ssh
```

Never copy the private file `kali_lab` anywhere.

### Step 3: the router

1. Download `openwrt-25.12.7-x86-64-generic-ext4-combined.img.gz` from
   `https://downloads.openwrt.org/releases/25.12.7/targets/x86/64/` and compare its SHA-256 with the `sha256sums` file in
   the same place.
2. Unpack it to `router.img`. A warning about extra data at the end is normal.
3. Put these first-boot settings into the image as `/etc/uci-defaults/99-lab`. OpenWrt runs that file once, at the first
   start:

```sh
uci set network.lan.ipaddr='10.10.10.2'
uci set network.lan.netmask='255.255.255.0'
uci commit network
uci set dhcp.lan.ignore='1'
uci commit dhcp
uci set system.@system[0].hostname='leakguard'
uci commit system
mkdir -p /etc/dropbear
echo '<contents of kali_lab.pub>' > /etc/dropbear/authorized_keys
chmod 600 /etc/dropbear/authorized_keys
uci set dropbear.@dropbear[0].PasswordAuth='off'
uci set dropbear.@dropbear[0].RootPasswordAuth='off'
uci commit dropbear
exit 0
```

   We did this in Kali, by copying the second partition out of the image (`dd`), writing the file into it
   (`debugfs -w -R "write 99-lab /etc/uci-defaults/99-lab"`), and copying the partition back.
   Another way, which we did not test, is to start the VM with the plain image, press Enter in its console, type the same
   lines and reboot.

4. Rename the image to `router-flat.vmdk`, make its size a whole number of megabytes (130,023,424 bytes here), and create
   the small text file `router.vmdk` beside it:

```
# Disk DescriptorFile
version=1
CID=fffffffe
parentCID=ffffffff
createType="monolithicFlat"
RW 253952 FLAT "router-flat.vmdk" 0
ddb.virtualHWVersion = "22"
ddb.geometry.cylinders = "251"
ddb.geometry.heads = "16"
ddb.geometry.sectors = "63"
ddb.adapterType = "ide"
```

5. Create a VM that uses this disk: Linux 6.x 64-bit, BIOS, 256 MB memory, 1 processor, IDE disk, and two `e1000` network
   cards. The **first** card goes on VMnet2 and the **second** on NAT.
6. Start it and log in from Windows. Then install Python:

```bash
ssh -i ~/.ssh/kali_lab root@10.10.10.2
apk update && apk add python3-light && mkdir -p /root/leakguard
```

7. Copy LeakGuard and the model over. The router needs `scp -O` (the older copy method):

```bash
scp -O -i ~/.ssh/kali_lab router_guard.py model.json root@10.10.10.2:/root/leakguard/
```

### Step 4: move the insider behind the router

1. In Kali, add a network profile with a fixed address:

```bash
nmcli con add type ethernet con-name lab-router ifname eth0 autoconnect yes \
  connection.autoconnect-priority 50 ipv4.method manual ipv4.addresses 10.10.10.10/24 \
  ipv4.gateway 10.10.10.2 ipv4.dns 10.10.10.2 ipv6.method disabled
```

2. Shut Kali down. In its VM settings change the network card from NAT to **VMnet2**. We also lowered its memory to 4 GB,
   because three machines run at the same time.
3. Start Kali and check the whole path:

```bash
ip -br a                       # eth0 should show 10.10.10.10
ping -c 2 10.10.10.2           # the router
ping -c 2 192.168.160.131      # the receiver, through the router
```

## Go back to the Part 1 layout

1. In Kali: `nmcli con delete lab-router`, then shut it down.
2. Copy `H:\Vmware\Kali.vmx.before-router` over `H:\Vmware\Kali.vmx`. This is the saved setup with 8 GB and NAT.
3. Start Kali and check its address with `ip -br a`.

## Where things are on this PC

| What | Where |
|---|---|
| Insider VM | `H:\Vmware\Kali.vmx` |
| Receiver VM | `H:\Vms\kali-receiver.vmx` |
| Router VM | `H:\Vms\openwrt-router\openwrt-router.vmx` |
| Working copy of the scripts, recordings and results | `D:\kalishare\covert-lab\` |
| Backup of the scripts, and this documentation | `H:\BRAC\COURSES\CSE\CSE496\Project\` |
| Copy the experiments run from | `~/covert-lab` on each Kali machine |
| LeakGuard on the router | `/root/leakguard/` |
| Received files and their log | `~/covert-lab/received/` on the receiver |
