import csv
from pathlib import Path

from airhawk.schemas import Network


def parse_airodump_csv(path: Path):
    end = False
    with open(path, encoding="utf8") as f:
        networks: list[Network] = []
        for index, line in enumerate(
            f.read().splitlines(),
            start=-1,  # skip unnecessary lines
        ):
            if not line.strip() or line.startswith("BSSID"):
                continue
            if line.startswith("Station MAC"):
                end = True
                continue
            list_of_items = next(csv.reader([line]))
            if end:
                station_bssid = list_of_items[5].strip()
                if station_bssid == "(not associated)":
                    continue
                for network in networks:
                    if network.bssid == station_bssid:
                        network.connections += 1
                continue
            networks.append(
                Network(
                    id=str(index),
                    bssid=list_of_items[0].strip(),
                    connections=0,
                    power=list_of_items[8].strip(),
                    beacons=list_of_items[9].strip(),
                    data=list_of_items[10].strip(),
                    speed=list_of_items[4].strip(),
                    enc=list_of_items[5].strip(),
                    channel=list_of_items[3].strip(),
                    essid=list_of_items[13].strip(),
                )
            )
        return networks
