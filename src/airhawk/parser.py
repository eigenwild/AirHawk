import csv
from pathlib import Path

from airhawk.schemas import Network


def parse_airodump_csv(path: Path):
    with open(path, encoding="utf8") as f:
        networks: list[Network] = []
        for index, line in enumerate(
            f.read().splitlines(),
            start=-1,  # skip unnecessary lines
        ):
            if not line.strip() or line.startswith("BSSID"):
                continue
            if line.startswith("Station MAC"):
                break
            list_of_items = next(csv.reader([line]))
            networks.append(
                Network(
                    id=str(index),
                    bssid=list_of_items[0].strip(),
                    power=list_of_items[8].strip(),
                    enc=list_of_items[5].strip(),
                    channel=list_of_items[3].strip(),
                    essid=list_of_items[13].strip(),
                )
            )
        return networks
