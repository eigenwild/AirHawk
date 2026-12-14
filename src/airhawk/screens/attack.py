from pathlib import Path
from typing import TYPE_CHECKING

from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import Screen
from textual.widgets import Footer, Header, Label, Log

from airhawk.attacks.sniffing_protocols import Sniffing_protocols
from airhawk.screens.recover_key import RecoverKey

if TYPE_CHECKING:
    from airhawk.app import AirhawkApp


class AttackScreen(Screen):
    app: AirhawkApp

    BINDINGS = [Binding("escape", "app.pop_screen", "Back")]

    def __init__(self, protocol: str, bssid: str, essid: str, channel: str):
        super().__init__()
        self.bssid = bssid
        self.essid = essid
        self.protocol = protocol
        self.channel = channel
        self.sniffing_protocols: Sniffing_protocols | None = None

    def compose(self) -> ComposeResult:
        yield Header(True, name="Airhawk")
        yield Label(
            f"Target: {self.essid or self.bssid}  ({self.protocol})  CH:{self.channel}"
        )
        yield Log(id="attack-log")
        yield Footer()

    def on_mount(self):
        self.sniffing_protocols = Sniffing_protocols(
            self.app.prefix, self.notify, self.log_line
        )
        self.handle_protocols()

    def on_unmount(self):
        self.workers.cancel_all()
        if self.sniffing_protocols:
            self.sniffing_protocols.stop()

    def log_line(self, text: str):
        self.app.call_from_thread(self.query_one("#attack-log", Log).write_line, text)

    @work(exclusive=True, thread=True)
    def handle_protocols(self):
        enc = self.protocol.strip()
        assert self.sniffing_protocols

        if not self.app.iface:
            self.app.call_from_thread(
                self.notify, "Interface is not specified", severity="error"
            )
            self.app.call_from_thread(self.app.pop_screen)
            return

        if enc == "WEP":
            result = self.sniffing_protocols.WEP(
                bssid=self.bssid, channel=self.channel, iface=self.app.iface
            )
            self.app.call_from_thread(self.notify, result)
            self.app.call_from_thread(self.app.pop_screen)

        elif enc == "WPA3":
            self.sniffing_protocols.WPA3()
            self.app.call_from_thread(self.app.pop_screen)

        elif "WPA" in enc:
            result = self.sniffing_protocols.WPA(
                bssid=self.bssid, channel=self.channel, iface=self.app.iface
            )
            if "not captured" in result.lower():
                self.app.call_from_thread(self.app.pop_screen)
                return
            cap = self.sniffing_protocols.find_captured_file()
            self.app.call_from_thread(self._open_recovery, cap)

        else:
            self.app.call_from_thread(
                self.notify, f"Unknown protocol: {enc}", severity="error"
            )
            self.app.call_from_thread(self.app.pop_screen)

    def _open_recovery(self, cap: Path | None):
        if not cap:
            self.notify("Cannot find cap file", severity="error")
            self.app.pop_screen()
            return
        self.app.switch_screen(RecoverKey(source=cap, label=self.essid))
