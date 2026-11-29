from typing import TYPE_CHECKING

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import Screen
from textual.widgets import Footer, Header, Label

if TYPE_CHECKING:
    from airhawk.engine import AirhawkApp


class DoSAttack(Screen):
    app: AirhawkApp
    BINDINGS = [Binding("escape", "app.pop_screen", "Back")]

    def __init__(self):
        super().__init__()

    def compose(self) -> ComposeResult:
        yield Header(True, name="Airhawk")
        yield Label("DoSAttack")
        yield Label("Not implemented yet")
        yield Footer()
