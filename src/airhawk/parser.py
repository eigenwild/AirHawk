import csv
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Network:
    bssid: str
    power: int
    enc: str
    essid: str


def parse_airodump_csv(path: Path):
    with open(path, encoding="utf8") as f:
        networks: list[Network] = []
        for line in f.read().splitlines():
            if not line.strip() or line.startswith("BSSID"):
                continue
            if line.startswith("Station MAC"):
                break
            list_of_items = next(csv.reader([line]))
            print(list_of_items)
            networks.append(
                Network(
                    bssid=list_of_items[0].strip(),
                    power=int(list_of_items[8].strip()),
                    enc=list_of_items[5].strip(),
                    essid=list_of_items[13].strip(),
                )
            )
        print(networks)
