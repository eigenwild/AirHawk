import subprocess
import time
from dataclasses import asdict
from pathlib import Path

from rich.console import Console
from rich.live import Live
from rich.table import Table

from airhawk.interface import is_monitor, set_monitor
from airhawk.parser import parse_airodump_csv
from airhawk.schemas import Network
from airhawk.state import AppState

prefix = Path(__file__).resolve().parent.parent / "cache" / "airhawk"


def wait_for_file(since: float, timeout: int = 10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        file = get_data()
        if not file:
            time.sleep(0.5)
            continue
        if file.stat().st_mtime < since:
            time.sleep(0.5)
            print("Waiting...")
            continue
        return file


def get_data() -> Path | None:
    for _, _, files in prefix.parent.walk():
        if files:
            return prefix.parent / files.pop()
    return None


def build_table(file: Path):
    table = Table(title="Networks")  # table

    res = parse_airodump_csv(file)
    rows = [list(asdict(el).values()) for el in res]
    columns = list(Network.__annotations__.keys())
    for column in columns:
        table.add_column(column)
    for row in rows:
        table.add_row(*row)

    return table


def output_parsed_data(file: Path):

    with Live(build_table(file), refresh_per_second=4) as live:
        while True:
            time.sleep(4)
            live.update(build_table(file))


def packet_sniffing(state: AppState):
    print("packet_sniffing")
    if not state.iface:
        print("Interface is not specified")
        return
    if not is_monitor(state.iface):
        is_setted = set_monitor(state.iface)
        if not is_setted:
            return
    starting_time = time.time() - 1
    proc = subprocess.Popen(
        [
            "airodump-ng",
            "-w",
            prefix,
            "--output-format",
            "csv",
            state.iface,
        ],
        stdout=subprocess.DEVNULL,
    )
    try:
        file = wait_for_file(starting_time)
        if not file:
            print("Cannot find an csv file")
            return
        output_parsed_data(file)
    except KeyboardInterrupt:
        proc.terminate()
        proc.wait(timeout=2)
