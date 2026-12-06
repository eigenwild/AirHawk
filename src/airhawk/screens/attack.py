import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import Screen
from textual.widgets import Footer, Header, Label, Log
from textual_fspicker import FileOpen, Filters

from attacks.sniffing_protocols import Sniffing_protocols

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
            self.app.call_from_thread(self._pick_wordlist)

        else:
            self.app.call_from_thread(
                self.notify, f"Unknown protocol: {enc}", severity="error"
            )
            self.app.call_from_thread(self.app.pop_screen)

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
        self.recover_key(path)

    @work(exclusive=True, thread=True)
    def recover_key(self, wordlist_path: Path):
        assert self.sniffing_protocols
        cap_file = self.sniffing_protocols.find_captured_file()
        if not cap_file:
            self.app.call_from_thread(
                self.notify, "Cannot find cap file", severity="error"
            )
            self.app.call_from_thread(self.app.pop_screen)
            return

        hc_output = self.sniffing_protocols.prefix / "output.hc22000"

        try:
            subprocess.run(
                ["hcxpcapngtool", str(cap_file), "-o", str(hc_output)],
                check=True,
            )
            proc = subprocess.Popen(
                [
                    "hashcat",
                    "-m",
                    "22000",
                    "-D",
                    "1,2",
                    "--quiet",
                    "--status",
                    "--status-timer=15",
                    str(hc_output),
                    str(wordlist_path),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            assert proc.stdout
            found_key = None
            for line in proc.stdout:
                stripped = line.strip()
                self.log_line(stripped)
                if ":" in stripped and hc_output.name in stripped:
                    self.notify(message=f"guessed password: {stripped}")
                    found_key = stripped.split(":")[-1]
            proc.wait()

            if found_key:
                self.app.call_from_thread(self.notify, f"Key found: {found_key}")
            else:
                self.app.call_from_thread(
                    self.notify, "Key not found", severity="warning"
                )

        except FileNotFoundError, subprocess.CalledProcessError:
            self.log_line("hashcat unavailable, falling back to aircrack-ng")
            proc = subprocess.Popen(
                ["aircrack-ng", str(cap_file), "-w", str(wordlist_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            assert proc.stdout
            found_key = None
            for line in proc.stdout:
                stripped = line.strip()
                self.log_line(stripped)
                if "KEY FOUND!" in stripped:
                    found_key = stripped.split("[")[1].split("]")[0].strip()
            proc.wait()

            if found_key:
                self.app.call_from_thread(self.notify, f"Key found: {found_key}")
            else:
                self.app.call_from_thread(
                    self.notify, "Key not found", severity="warning"
                )

        self.app.call_from_thread(self.app.pop_screen)
