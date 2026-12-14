from typing import TYPE_CHECKING

from textual.app import ComposeResult
from textual.screen import Screen
from textual.widgets import Footer, Header, Label, ListItem, ListView

from airhawk.screens.dos_attack import DoSAttack
from airhawk.screens.packet_sniffing import PacketSniffing
from airhawk.screens.recover_key import RecoverKey
from airhawk.screens.switch_adapter import SwitchAdapter

if TYPE_CHECKING:
    from airhawk.app import AirhawkApp

MODES = {
    "switch_adapter": "Switch wireless adapter",
    "packet_sniffing": "Packet sniffing",
    "recover_key": "Recover 4-Handshake Key",
    "dos_attack": "DoS attack",
}

actions = {
    "switch_adapter": SwitchAdapter,
    "packet_sniffing": PacketSniffing,
    "recover_key": RecoverKey,
    "dos_attack": DoSAttack,
}


class MainMenu(Screen):
    app: AirhawkApp

    BINDINGS = [
        ("1", "open_switch_adapter", "SwitchAdapter"),
        ("2", "open_packet_sniffing", "PacketSniffing"),
        ("2", "open_recover_key", "RecoverKey"),
        ("3", "open_dos_attack", "DoSAttack"),
        ("q", "app.quit", "Quit"),
    ]

    def action_open_switch_adapter(self):
        self.app.push_screen(SwitchAdapter())

    def action_open_packet_sniffing(self):
        self.app.push_screen(PacketSniffing())

    def action_open_recover_key(self):
        self.app.push_screen(RecoverKey())

    def action_open_dos_attack(self):
        self.app.push_screen(DoSAttack())

    def compose(self) -> ComposeResult:
        yield Header(True, name="Airhawk")
        yield Label(f"Current interface: {self.app.iface}", id="current-iface")
        yield ListView(
            *[ListItem(Label(label), id=key) for key, label in MODES.items()]
        )
        yield Footer()

    def on_list_view_selected(self, event: ListView.Selected):
        screen_cls = actions.get(event.item.id or "")
        if screen_cls:
            self.app.push_screen(screen_cls())
