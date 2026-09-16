from dataclasses import dataclass


@dataclass
class Network:
    id: str
    bssid: str
    power: str
    enc: str
    essid: str
