from dataclasses import dataclass


@dataclass
class AppState:
    iface: str | None = None
