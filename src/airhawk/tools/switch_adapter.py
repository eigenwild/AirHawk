import psutil

from airhawk.state import AppState


def switch_adapter(state: AppState):
    interfaces = list(psutil.net_if_addrs())

    if not interfaces:
        print("No interfaces found")
        return
    while True:
        print("Available interfaces:")
        for index, interface in enumerate(interfaces, start=1):
            print(f"{index}. {interface}")
        choice = input(">").strip()
        if not choice.isdigit():
            print("Enter a valid number")
            continue
        idx = int(choice) - 1
        if not 0 <= idx < len(interfaces):
            print("Out of range")
            continue
        state.interface = interfaces[idx]
        print(f"Interface set to {state.interface}")
        return
