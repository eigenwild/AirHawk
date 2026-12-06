<div align="center">

# AirHawk

![Python](https://img.shields.io/badge/Python-3.14+-3776AB?logo=python&logoColor=white)
![Textual](https://img.shields.io/badge/Textual-TUI-00AA00)
![aircrack-ng](https://img.shields.io/badge/aircrack--ng-suite-red)
![License](https://img.shields.io/badge/License-MIT-yellow)

**Wireless penetration testing tool with a terminal UI.**

AirHawk is a TUI wrapper around the aircrack-ng suite for wireless network auditing. It provides real-time network scanning, adapter management, and automated WEP attack workflows — all from a single terminal interface built with Textual.

</div>

## Features

- **Network scanning** — real-time discovery via airodump-ng with a live-updating table (BSSID, ESSID, channel, encryption, signal power)
- **Adapter management** — switch between wireless adapters and auto-enable monitor mode
- **WEP attack flow** — automated capture → ARP replay → aircrack-ng pipeline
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
├── engine.py               # App entry, screen routing, global state
├── interface.py            # Monitor mode detection and setup
├── parser.py               # Airodump CSV parser
├── schemas.py              # Data models (Network, NotifyFunc)
├── sniffing_protocols.py   # WEP/WPA attack workflows
└── tools/
    ├── packet_sniffing.py  # Network scanning screen
    ├── switch_adapter.py   # Adapter selection screen
    └── dos_attack.py       # DoS attack screen (placeholder)
```

## Roadmap

- [ ] WPA/WPA2 handshake capture and cracking
- [ ] WPA3 support
- [ ] Deauthentication attack
- [ ] Target selection with detailed network info
- [ ] Export scan results

## Disclaimer

This tool is intended for **authorized security testing and educational purposes only**. Unauthorized access to computer networks is illegal. Always obtain explicit permission before testing any network you do not own.

## Issues

### An error occurred while executing the function:
- 