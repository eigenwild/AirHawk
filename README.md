<div align="center">

# AirHawk

![Python](https://img.shields.io/badge/Python-3.14+-3776AB?logo=python&logoColor=white)
![Textual](https://img.shields.io/badge/Textual-TUI-00AA00)
![aircrack-ng](https://img.shields.io/badge/aircrack--ng-suite-red)
![License](https://img.shields.io/badge/License-MIT-yellow)

**Wireless penetration testing tool with a terminal UI.**

AirHawk is a TUI wrapper around the aircrack-ng suite for wireless network auditing. It provides real-time network scanning, adapter management, and automated attack workflows (WEP, WPA/WPA2 handshake capture with offline key recovery, and deauthentication) — all from a single terminal interface built with Textual.

</div>

## Features

- **Network scanning** — real-time discovery via airodump-ng with a live-updating table (BSSID, ESSID, channel, encryption, signal power)
- **Adapter management** — switch between wireless adapters and auto-enable monitor mode
- **WEP attack flow** — automated capture → ARP replay → aircrack-ng pipeline
- **WPA/WPA2 flow** — deauth-driven handshake capture → offline key recovery (hashcat, with aircrack-ng fallback)
- **Deauthentication attack** — flood 802.11 deauth frames to disconnect clients from a target network
- **Protocol routing** — click a network in the table, AirHawk picks the attack based on encryption type
- **Terminal UI** — keyboard-driven navigation, no GUI dependencies

## Prerequisites

- Linux with a wireless adapter that supports monitor mode
- [aircrack-ng](https://www.aircrack-ng.org/) suite installed
- Python 3.14+
- [uv](https://docs.astral.sh/uv/) package manager

## Getting Started

```bash
git clone https://github.com/MEDABIBA/AirHawk && cd AirHawk
```

Install dependencies:

```bash
uv sync
```

Run (requires root for monitor mode and packet injection):

```bash
sudo uv run airhawk
```

## Project Structure

```
src/airhawk/
├── __init__.py                 # Package entry point (main)
├── app.py                      # AirhawkApp — global state, screen routing
├── interface.py                # Monitor mode detection and setup
├── parser.py                   # airodump-ng CSV parser
├── schemas.py                  # Data models (Network, NotifyFunc)
├── list_view.tcss              # Textual stylesheet
├── attacks/
│   ├── sniffing_protocols.py   # WEP/WPA capture + crack workflows
│   └── key_recovery.py         # Offline WPA key recovery (hashcat / aircrack-ng)
└── screens/
    ├── main_menu.py            # Main menu
    ├── switch_adapter.py       # Adapter selection screen
    ├── network_scanner.py      # Shared live-scan table (base screen)
    ├── packet_sniffing.py      # Packet-sniffing scan screen
    ├── attack.py               # Protocol routing + handshake capture
    ├── recover_key.py          # Key-recovery screen
    ├── dos_attack.py           # DoS (deauth) target-selection screen
    └── dos_running.py          # DoS (deauth) runtime + live log
```

## Roadmap

- [x] WPA/WPA2 handshake capture and cracking
- [ ] WPA3 support
- [x] Deauthentication attack

## Disclaimer

This tool is intended for **authorized security testing and educational purposes only**. Unauthorized access to computer networks is illegal. Always obtain explicit permission before testing any network you do not own.

## Troubleshooting

### `Restart the application with higher privileges`
Monitor mode and packet injection require root. If you hit this, run with `sudo`:
`sudo uv run airhawk`

### Few networks found, or everything on a single channel
If the scan shows only a handful of networks — or all of them on the same
channel (often channel 1) — the adapter is barely receiving; this is not a
software bug. The card still hops channels (verify with
`iw dev <iface> info`), but there is nothing to hear on the others. Common
causes:

- **USB 3.0 interference.** USB 3.0 ports emit broadband noise in the 2.4 GHz
  band and desensitize the adapter, so only the strongest nearby AP survives.
  Move the adapter to a **USB 2.0** port, or use an extension cable to get it
  away from the chassis.

## How it works

### Packet sniffing
Sniffing depends on the encryption protocol the router uses — most often
WPA/WPA2. In that case the capture succeeds only if a client is (or becomes)
connected to the target network, because the handshake is captured on
(re)association. If sniffing fails, check whether anyone is connected to the
network (the `connections` column).

### Key recovery, and why you may get `key not found`
Key recovery runs offline against a captured `.cap` / `.hc22000` file and a
wordlist (hashcat, falling back to aircrack-ng). `key not found` means the
password was simply not in the wordlist — the capture is fine, the dictionary
is not. Try a larger or more targeted wordlist.

### The "DoS attack" is a deauthentication attack
The **DoS attack** menu entry performs an 802.11 **deauthentication** attack
(`aireplay-ng --deauth`), not a traffic flood or DDoS. It repeatedly sends
deauth frames to the selected BSSID to knock its clients off the network. The
adapter must be on the target's channel for the attack to be effective.