# import subprocess
# import time
from dataclasses import asdict, dataclass
# from pathlib import Path

# from rich.live import Live
# from rich.table import Table
from textual.screen import Screen

# from airhawk.interface import is_monitor, set_monitor
# from airhawk.parser import parse_airodump_csv
# from airhawk.schemas import Network
# from airhawk.state import AppState


@dataclass
class PacketSniffing(Screen):
    def __init__(self):
        super().__init__()
    # prefix = Path(__file__).resolve().parent.parent / "cache" / "airhawk"

    # def wait_for_file(self, since: float, timeout: int = 10):
    #     deadline = time.time() + timeout
    #     while time.time() < deadline:
    #         file = self.get_data()
    #         if not file:
    #             time.sleep(0.5)
    #             continue
    #         if file.stat().st_mtime < since:
    #             time.sleep(0.5)
    #             self.log.info("Waiting for packets...")
    #             continue
    #         return file

    # def get_data(self) -> Path | None:
    #     for _, _, files in self.prefix.parent.walk():
    #         if files:
    #             return self.prefix.parent / files.pop()
    #     return None

    # def build_table(self, file: Path):
    #     table = Table(title="Networks")  # table

    #     self.parsed_airodump_data = parse_airodump_csv(file)
    #     rows = [list(asdict(el).values()) for el in self.parsed_airodump_data]
    #     columns = list(Network.__annotations__.keys())
    #     for column in columns:
    #         table.add_column(column)
    #     for row in rows:
    #         table.add_row(*row)

    #     return table

    # def output_parsed_data(self, file: Path):
    #     with Live(self.build_table(file), refresh_per_second=5) as live:
    #         while True:
    #             time.sleep(5)
    #             live.update(self.build_table(file))

    # def run(self, state: AppState):
    #     self.log.info("packet_sniffing")
    #     if not state.iface:
    #         self.log.error("Interface is not specified")
    #         return
    #     if not is_monitor(state.iface):
    #         is_setted = set_monitor(state.iface)
    #         if not is_setted:
    #             return
    #     starting_time = time.time() - 1
    #     proc = subprocess.Popen(
    #         [
    #             "airodump-ng",
    #             "-w",
    #             self.prefix,
    #             "--output-format",
    #             "csv",
    #             state.iface,
    #         ],
    #         stdout=subprocess.DEVNULL,
    #     )

    #     try:
    #         file = self.wait_for_file(starting_time)
    #         if not file:
    #             self.log.error("Cannot find an csv file")
    #             return
    #         self.output_parsed_data(file)
    #     except KeyboardInterrupt:
    #         proc.terminate()
    #         proc.wait(timeout=2)
