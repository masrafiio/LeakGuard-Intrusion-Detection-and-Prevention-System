# 10. Troubleshooting

Previous: [Reference](09-reference.md) | [Main page](../README.md) | Next: [History and decisions](11-history.md)

## Network

| Problem | Likely reason | Fix |
|---|---|---|
| The insider has no network at all | The router VM is off | Start `openwrt-router`, wait half a minute, then check with `ping 10.10.10.2` |
| It worked, and after an attack nothing gets an answer | LeakGuard blocked the insider | On the router: `nft delete table inet leakguard` |
| Still blocked after LeakGuard was stopped | Stopping it does not remove the block | The same command |
| The receiver does not answer | Its address changed | Run `ip -br a` on the receiver and use the new address |
| `Connection refused` with SSH | SSH is not running | In Kali: `sudo systemctl enable --now ssh` |
| `scp` to the router fails | OpenWrt has only the older copy method | Use `scp -O` |
| `/mnt/hgfs` is empty in Kali | The shared folder is not mounted | `sudo vmhgfs-fuse .host:/ /mnt/hgfs -o allow_other` |

## Attack scripts

| Problem | Likely reason | Fix |
|---|---|---|
| `no DNS answer for ...` | The receiver script is not running, or the router blocked you | Start `receiver.py`, or unblock |
| `Address already in use` in `receiver.py` | It is already running, or another program uses port 53 or 80 | `sudo ss -lntup` shows which program |
| `Operation not permitted` | Raw packets need root | Use `sudo` for `exfil.py` and `receiver.py` |
| The hash differs, although nothing is missing | The secret file was created on Windows, with other line endings | Create it in Kali |
| Speeds look odd after a repeat | Old and new lines in `runs.csv` are averaged | Move the old file away first |

## Detectors

| Problem | Likely reason | Fix |
|---|---|---|
| Every run is "clean" with 0 events | Wrong `--home` address | Use 192.168.160.130 for the existing recordings |
| `rules not found` | The Suricata rules were never downloaded | `sudo suricata-update` |
| Hundreds of "invalid checksum" alerts | The recording was made on the sending machine | Normal. They are not counted |
| `No module named 'sklearn'` or `'matplotlib'` | Package missing | `sudo apt install -y python3-sklearn python3-matplotlib` |
| `needs at least one normal*.pcap` | The AI has nothing to learn from | Put `normal.pcap` in `pcaps/` |
| `not a classic Ethernet pcap` | Wireshark saved the file as pcapng | `editcap -F pcap in.pcapng out.pcap` |

## LeakGuard and the router scripts

| Problem | Likely reason | Fix |
|---|---|---|
| `the guard did not start` | The router is not reachable, or files are missing | Check `ls /root/leakguard`. It needs `router_guard.py` and `model.json` |
| No alert, although an attack is running | The attack uses something LeakGuard does not check, or `--lan` does not include the device | See [Limitations](08-limitations.md#what-gets-past-leakguard) |
| `has no model for web addresses` | Old `model.json` with the new `router_guard.py` | Run `export_model.py` again and copy both files to the router |
| A website without HTTPS stops during an upload | The upload limit: 4 KB per minute and web server | Expected. `nft delete table inet leakguard` removes it |
| `http:fast:form` ends with `no HTTP answer` and no alert | The receiver still runs the old `receiver.py` | Stop it with Ctrl+C and start it again |
| `the guard did not start`, and the error names `C:/Program Files/Git` | Git Bash changed the folder given with `--guard-dir` | `export MSYS_NO_PATHCONV=1` first, or use PowerShell |
| An alert, but nothing is blocked | Started without `--block` | Add `--block` |
| `run_router_lab.py` cannot log in | Key not accepted | Try `ssh -i <key> pugpugi@10.10.10.10` by hand |
| The iodine test hangs or fails at once | `sudo` asks for a password over SSH | See [iodine](06-running-experiments.md#iodine) |
| The iodine "raw" test really runs in DNS mode | The server announces an address the client cannot reach | Start the server with `-n <its address>`. The script does this, and `mode_really_used` shows the mode |

## Memory

Three machines need about 8.3 GB together. If Windows gets slow, close other large programs, such as an Android emulator.
