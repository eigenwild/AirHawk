import logging
from collections.abc import Callable
from dataclasses import dataclass

import psutil
from rich.prompt import Prompt

from airhawk.state import AppState
from airhawk.tools.dos_attack import dos_attack
from airhawk.tools.packet_sniffing import packet_sniffing
from airhawk.tools.switch_adapter import switch_adapter


@dataclass
class Mode:
    label: str
    run: Callable[[AppState], None]


MODES: dict[str, Mode] = {
    "1": Mode("Switch wireless adapter", switch_adapter),
    "2": Mode("Packet sniffing", packet_sniffing.run),
    "3": Mode("DoS attack", dos_attack),
}


@dataclass
class Engine:
    def __init__(self, state: AppState):
        self.state = state
        self.log = logging.getLogger("airhawk")

    def run(self):
        self.state.iface = self.init_interface()

        while True:
            self.log.info("Current interface: %s", self.state.iface)
            for keys, i in MODES.items():
                print(keys + ". " + i.label)
            choice = Prompt.ask("Select mode", choices=[*MODES, "q"])
            if choice == "q":
                break
            self.dispatch(choice)

    def dispatch(self, choice: str) -> None:
        if choice in MODES:
            MODES[choice].run(self.state)

    def init_interface(self):
        for iface in psutil.net_if_addrs():
            if iface != "lo":
                return iface
        return None
