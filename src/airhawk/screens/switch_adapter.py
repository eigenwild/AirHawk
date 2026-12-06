from typing import TYPE_CHECKING

import psutil
from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import Screen
from textual.widgets import Footer, Header, Label, ListItem, ListView

if TYPE_CHECKING:
    from airhawk.screens.main_menu import AirhawkApp


class SwitchAdapter(Screen):
    app: AirhawkApp
    BINDINGS = [
        Binding(str(i), f"select_iface({i - 1})", f"{iface}")
        for i, iface in enumerate(psutil.net_if_addrs(), 1)
    ] + [Binding("escape", "app.pop_screen", "Back")]

    def __init__(self):
        super().__init__()
        self.interfaces = list(psutil.net_if_addrs())

    def compose(self) -> ComposeResult:
        yield Header(True, name="Airhawk")
        yield Label("Available interfaces")
        if self.interfaces:
            yield ListView(
                *[
                    ListItem(Label(name), id=f"iface_{key}")
                    for key, name in enumerate(self.interfaces)
                ]
            )
        else:
            yield Label("No interfaces found")
        yield Footer()

    def action_select_iface(self, index: int):
        if index < len(self.interfaces):
            self.app.iface = self.interfaces[index]
            self.app.pop_screen()

    def on_list_view_selected(self, event: ListView.Selected):
        if not event.item.id:
            return
        self.app.iface = self.interfaces[int(event.item.id.removeprefix("iface_"))]
        self.app.pop_screen()
