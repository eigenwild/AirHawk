from dataclasses import dataclass


@dataclass
class Network:
    id: str
    bssid: str
    power: str
    enc: str
    channel: str
    essid: str
