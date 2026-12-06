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

actions = {
    "switch_adapter": SwitchAdapter,
    "packet_sniffing": PacketSniffing,
    "dos_attack": DoSAttack,
}


class MainMenu(Screen):
    app: AirhawkApp

    BINDINGS = [
        ("1", "open_switch_adapter", "SwitchAdapter"),
        ("2", "open_packet_sniffing", "PacketSniffing"),
        ("3", "open_dos_attack", "DoSAttack"),
        ("q", "app.quit", "Quit"),
    ]

    def action_open_switch_adapter(self):
        self.app.push_screen(SwitchAdapter())

    def action_open_packet_sniffing(self):
        self.app.push_screen(PacketSniffing())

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


class AirhawkApp(App):
    iface: reactive[str | None] = reactive(init_interface)
    prefix = Path(__file__).resolve().parent.parent.parent / "cache"

    CSS_PATH = "list_view.tcss"

    # SCREENS = {
    #     "switch_adapter": SwitchAdapter,
    #     "packet_sniffing": PacketSniffing,
    #     "dos_attack": DoSAttack,
    # }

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
