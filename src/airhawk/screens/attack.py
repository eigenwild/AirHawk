from typing import TYPE_CHECKING

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import Screen
from textual.widgets import Footer, Header, Label, Log

from attacks.sniffing_protocols import Sniffing_protocols

if TYPE_CHECKING:
    from airhawk.screens.main_menu import AirhawkApp


class AttackScreen(Screen):
    app: AirhawkApp

    BINDINGS = [Binding("escape", "app.pop_screen", "Back")]

    def __init__(self, protocol: str, bssid: str, essid: str, channel: str):
        super().__init__()
        self.bssid = bssid
        self.essid = essid
        self.protocol = protocol
        self.channel = channel

    def on_mount(self):
        self.sniffing_protocols = Sniffing_protocols(
            self.app.prefix, self.notify, self.log_line, self.on_attack_finished
        )
        self.handle_protocols()

    def compose(self) -> ComposeResult:
        yield Header(True, name="Airhawk")
        yield Label(
            f"Target: {self.essid or self.bssid}  ({self.protocol})  CH:{self.channel}"
        )
        yield Log(id="attack-log")
        yield Footer()

    def on_unmount(self):
        self.workers.cancel_all()
        self.sniffing_protocols.stop()

    def log_line(self, text: str):
        self.app.call_from_thread(self.query_one("#attack-log", Log).write_line, text)

    def handle_protocols(self):
        enc = self.protocol.strip()

        if not self.app.iface:
            self.notify("Interface is not specified", severity="error")
            return self.app.pop_screen()

        assert self.app.iface

        if enc == "WEP":
            self.sniffing_protocols.WEP(
                bssid=self.bssid, channel=self.channel, iface=self.app.iface
            )
        elif enc == "WPA3":
            self.sniffing_protocols.WPA3()
        elif "WPA" in enc:
            self.sniffing_protocols.WPA(
                bssid=self.bssid, channel=self.channel, iface=self.app.iface
            )

        else:
            self.notify(f"Unkown protocol: {enc}", severity="error")
            self.app.pop_screen()

    def on_attack_finished(self):
        self.app.call_from_thread(self.app.pop_screen)
