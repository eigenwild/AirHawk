from dataclasses import dataclass
from typing import Protocol

from textual.notifications import SeverityLevel


@dataclass
class Network:
    id: str
    bssid: str
    connections: int
    power: str
    beacons: str
    data: str
    speed: str
    enc: str
    channel: str
    essid: str


class NotifyFunc(Protocol):
    def __call__(
        self,
        message: str,
        *,
        title: str = "",
        severity: SeverityLevel = "information",
        timeout: float | None = None,
        markup: bool = True,
    ) -> None: ...
