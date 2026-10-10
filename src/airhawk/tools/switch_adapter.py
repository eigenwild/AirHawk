import logging

from textual.screen import Screen

log = logging.getLogger("airhawk")


class SwitchAdapter(Screen):
    def __init__(self):
        super().__init__()

    # interfaces = list(psutil.net_if_addrs())

    # if not interfaces:
    #     log.error("No interfaces found")
    #     return
    # while True:
    #     print("Available interfaces:")
    #     for index, iface in enumerate(interfaces, start=1):
    #         print(f"{index}. {iface}")
    #     choice = Prompt.ask(
    #         "Select interface", choices=[str(i) for i in range(1, len(interfaces) + 1)]
    #     )
    #     idx = int(choice) - 1
    #     state.iface = interfaces[idx]
    #     log.info("Interface set to %s", state.iface)
    #     return
