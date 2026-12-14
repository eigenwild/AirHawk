from pathlib import Path
from typing import TYPE_CHECKING

from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import Screen
from textual.widgets import Footer, Header, Label, Log
from textual_fspicker import FileOpen, Filters

from airhawk.attacks.key_recovery import KeyRecovery

if TYPE_CHECKING:
    from airhawk.app import AirhawkApp


class RecoverKey(Screen):
    app: AirhawkApp

    BINDINGS = [Binding("escape", "app.pop_screen", "Back")]

    def __init__(self, source: Path | None = None, label: str | None = None):
        super().__init__()
        self.source = source
        self.label = label
        self.recovery: KeyRecovery | None = None

    def compose(self) -> ComposeResult:
        yield Header(True, name="Airhawk")
        yield Label("Key recovery", id="status")
        yield Log(id="attack-log")
        yield Footer()

    def on_mount(self):
        self.recovery = KeyRecovery(self.app.prefix, self.notify, self.log_line)
        if self.source:
            self._pick_wordlist()
        else:
            self._pick_source()

    def on_unmount(self):
        self.workers.cancel_all()

    def log_line(self, text: str):
        self.app.call_from_thread(self.query_one("#attack-log", Log).write_line, text)

    def _pick_source(self):
        self.app.push_screen(
            FileOpen(
                title="Select .cap or .hc22000",
                filters=Filters(
                    ("Capture / hash", lambda p: p.suffix in (".cap", ".hc22000")),
                ),
            ),
            callback=self._on_source_selected,
        )

    def _on_source_selected(self, path: Path | None):
        if not path:
            self.app.pop_screen()
            return
        self.source = path
        self._pick_wordlist()

    def _pick_wordlist(self):
        self.app.push_screen(
            FileOpen(
                title="Select wordlist",
                filters=Filters(("Text files", lambda p: p.suffix == ".txt")),
            ),
            callback=self._on_wordlist_selected,
        )

    def _on_wordlist_selected(self, path: Path | None):
        if not path:
            self.app.pop_screen()
            return
        self.recover(path)

    @work(exclusive=True, thread=True)
    def recover(self, wordlist: Path):
        assert self.recovery and self.source
        key = self.recovery.recover(self.source, wordlist)
        if key:
            self.recovery.save(self.label or self.source.stem, key)
            self.app.call_from_thread(self.notify, f"Key found: {key}")
        else:
            self.app.call_from_thread(self.notify, "Key not found", severity="warning")
        self.app.call_from_thread(self.app.pop_screen)
