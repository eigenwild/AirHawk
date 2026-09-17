import logging

import psutil
from rich.prompt import Prompt

from airhawk.state import AppState

log = logging.getLogger("airhawk")


def switch_adapter(state: AppState):
    interfaces = list(psutil.net_if_addrs())

    if not interfaces:
        log.error("No interfaces found")
        return
    while True:
        print("Available interfaces:")
        for index, iface in enumerate(interfaces, start=1):
            print(f"{index}. {iface}")
        choice = Prompt.ask(
            "Select interface", choices=[str(i) for i in range(1, len(interfaces) + 1)]
        )
        idx = int(choice) - 1
        state.iface = interfaces[idx]
        log.info("Interface set to %s", state.iface)
        return
