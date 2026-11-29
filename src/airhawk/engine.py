from pathlib import Path

from textual.app import App, ComposeResult
from textual.css.query import NoMatches
from textual.reactive import reactive
from textual.screen import Screen
from textual.widgets import Footer, Header, Label, ListItem, ListView

from airhawk.interface import init_interface
from airhawk.tools.dos_attack import DoSAttack
from airhawk.tools.packet_sniffing import PacketSniffing
from airhawk.tools.switch_adapter import SwitchAdapter

MODES = {
    "switch_adapter": "Switch wireless adapter",
    "packet_sniffing": "Packet sniffing",
    "dos_attack": "DoS attack",
}


class MainMenu(Screen):
    app: AirhawkApp

    BINDINGS = [
        ("1", "app.push_screen('switch_adapter')", "SwitchAdapter"),
        ("2", "app.push_screen('packet_sniffing')", "PacketSniffing"),
        ("3", "app.push_screen('dos_attack')", "DoSAttack"),
        ("q", "app.quit", "Quit"),
    ]

    def compose(self) -> ComposeResult:
        yield Header(True, name="Airhawk")
        yield Label(f"Current interface: {self.app.iface}", id="current-iface")
        yield ListView(
            *[ListItem(Label(label), id=key) for key, label in MODES.items()]
        )
        yield Footer()

    def on_list_view_selected(self, event: ListView.Selected):
        self.app.push_screen(event.item.id or "")


class AirhawkApp(App):
    iface: reactive[str | None] = reactive(init_interface)
    prefix = Path(__file__).resolve().parent.parent.parent / "cache"

    CSS_PATH = "list_view.tcss"

    SCREENS = {
        "switch_adapter": SwitchAdapter,
        "packet_sniffing": PacketSniffing,
        "dos_attack": DoSAttack,
    }

    def __init__(self):
        super().__init__()

    def watch_iface(self, iface_value: int):
        try:
            self.query_one("#current-iface", Label).update(
                f"Current interface: {iface_value}"
            )
        except NoMatches:
            pass

    def get_default_screen(self) -> Screen:
        return MainMenu()
