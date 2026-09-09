import subprocess

from airhawk.interface import is_monitor, set_monitor
from airhawk.state import AppState


def packet_sniffing(state: AppState):
    print("packet_sniffing")
    if not state.iface:
        print("Interface is not specified")
        return
    if not is_monitor(state.iface):
        is_setted = set_monitor(state.iface)
        if not is_setted:
            return
    active_interface = subprocess.Popen(["airodump-ng", state.iface])
    print(active_interface)
