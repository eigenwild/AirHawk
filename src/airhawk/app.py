from pathlib import Path

from textual.app import App
from textual.css.query import NoMatches
from textual.reactive import reactive
from textual.screen import Screen
from textual.widgets import Label

from airhawk.interface import init_interface
from airhawk.screens.main_menu import MainMenu


class AirhawkApp(App):
    iface: reactive[str | None] = reactive(init_interface)
    prefix = Path(__file__).resolve().parent.parent.parent / "cache"

    CSS_PATH = "list_view.tcss"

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
