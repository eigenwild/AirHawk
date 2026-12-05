import subprocess
import time
from dataclasses import asdict
from pathlib import Path
from typing import TYPE_CHECKING

from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import Screen
from textual.widgets import DataTable, Footer, Header, Label
from textual.worker import get_current_worker

from airhawk.interface import is_monitor, set_monitor
from airhawk.parser import parse_airodump_csv
from airhawk.schemas import Network
from airhawk.sniffing_protocols import Sniffing_protocols

if TYPE_CHECKING:
    from airhawk.engine import AirhawkApp


class PacketSniffing(Screen):
    app: AirhawkApp
    BINDINGS = [Binding("escape", "app.pop_screen", "Back")]

    def __init__(self):
        super().__init__()
        (self.app.prefix / "networks").mkdir(
            parents=True, exist_ok=True
        )  # Create folder if dont exist
        self.prefix = self.app.prefix / "networks" / "airhawk"

        self.sniffing_protocols = Sniffing_protocols(self.app.prefix, self.notify)

    def compose(self) -> ComposeResult:
        yield Header(True, name="Airhawk")
        yield Label("Packet sniffing", id="status")
        yield DataTable(id="networks")
        yield Footer()

    def on_mount(self):
        self._since = time.time() - 1
        self.query_one("#networks", DataTable).add_columns(
            *Network.__annotations__.keys()
        )
        if not self.app.iface:
            self.notify("Interface is not specified", severity="error")
            return
        if not is_monitor(self.app.iface):
            is_setted = set_monitor(self.app.iface)
            if not is_setted:
                self.notify("Failed to set monitor mode", severity="error")
                return
        self.capture()
        self.set_interval(2, self.update_table)

    @work(exclusive=True, thread=True)
    def capture(self):
        worker = get_current_worker()
        if not self.app.iface:
            self.notify("Cannot find an active iface", severity="error")
            return
        proc = subprocess.Popen(
            [
                "airodump-ng",
                "-w",
                self.prefix,
                "--output-format",
                "csv",
                self.app.iface,
            ],
            stdout=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        file = self.wait_for_file()
        if not file:
            self.notify("Cannot find an csv file", severity="error")
            return
        try:
            while (
                proc.poll() is None and not worker.is_cancelled
            ):  # Check if proc is alive
                time.sleep(0.5)
        finally:
            proc.kill()

    def update_table(self):
        file = self._latest_csv()
        if not file:
            return
        parsed_airodump_data = parse_airodump_csv(file)
        rows = [list(asdict(el).values()) for el in parsed_airodump_data]
        table = self.query_one("#networks", DataTable)
        table.clear()
        table.add_rows(rows)

    def _latest_csv(self) -> Path | None:
        for _, _, files in self.prefix.parent.walk():
            if len(files) == 0:
                return None
            lastest_file = self.prefix.parent / files.pop()
            return (
                lastest_file
                if lastest_file and lastest_file.stat().st_mtime > self._since
                else None
            )

    def wait_for_file(self, timeout: int = 10):
        deadline = time.time() + timeout
        while time.time() < deadline:
            file = self._latest_csv()
            if not file:
                time.sleep(2)
                self.notify("Waiting for packets...", severity="information")
                continue
            return file

    def on_unmount(self):
        self.workers.cancel_all()
        self.sniffing_protocols.stop()

    def on_data_table_cell_selected(self, event: DataTable.CellSelected):
        selected_row = self.query_one("#networks", DataTable).get_row(
            event.cell_key.row_key
        )
        row = Network(
            id=selected_row[0],
            bssid=selected_row[1],
            connections=selected_row[2],
            power=selected_row[3],
            enc=selected_row[4],
            channel=selected_row[5],
            essid=selected_row[6],
        )
        self.handle_protocols(
            protocol=row.enc,
            bssid=row.bssid,
            channel=row.channel,
        )

    def handle_protocols(self, protocol: str, bssid: str, channel: str):
        if not self.app.iface:
            self.notify("Interface is not specified", severity="error")
            return
        enc = protocol.strip()

        if enc == "WEP":
            self.sniffing_protocols.WEP(
                bssid=bssid, channel=channel, iface=self.app.iface
            )
        elif enc == "WPA3":
            self.sniffing_protocols.WPA3()
        elif "WPA" in enc:
            self.sniffing_protocols.WPA(
                bssid=bssid, channel=channel, iface=self.app.iface
            )

        else:
            self.notify(f"Unkown protocol: {enc}", severity="error")
