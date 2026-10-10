from collections.abc import Callable
from dataclasses import dataclass

from textual.app import App, ComposeResult
from textual.widgets import Footer, Header, Label, ListItem, ListView

from airhawk.interface import init_interface
from airhawk.state import AppState
from airhawk.tools.dos_attack import DoSAttack
from airhawk.tools.packet_sniffing import PacketSniffing
from airhawk.tools.switch_adapter import SwitchAdapter

MODES = {
    "switch_adapter": "Switch wireless adapter",
    "packet_sniffing": "Packet sniffing",
    "dos_attack": "DoS attack",
}


class AirhawkApp(App):
    CSS_PATH = "list_view.tcss"

    SCREENS = {
        "switch_adapter": lambda: SwitchAdapter(),
        "packet_sniffing": PacketSniffing,
        "dos_attack": DoSAttack,
    }
    BINDINGS = [
        ("1", "push_screen('switch_adapter')", "SwitchApapter"),
        ("2", "'push_screen('packet_sniffing')", "PacketSniffing"),
        ("3", "push_screen('dos_attack')", "DoSAttack"),
        ("q", "quit", "Quit"),
    ]

    def __init__(self, state: AppState):
        super().__init__()
        self.state = state
        self.state.iface = init_interface()

    def compose(self) -> ComposeResult:
        yield Header(True, name="Airhawk")
        yield ListView(
            *[ListItem(Label(label), id=key) for key, label in MODES.items()]
        )
        yield Footer()

    def on_list_view_selected(self, event: ListView.Selected):
        self.push_screen(event.item.id or "")
