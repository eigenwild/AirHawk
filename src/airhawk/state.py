from dataclasses import dataclass


@dataclass
class AppState:
    interface: str | None = None
