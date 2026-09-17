import logging
import subprocess

log = logging.getLogger("airhawk")


def is_monitor(iface: str):
    try:
        with open(f"/sys/class/net/{iface}/type") as type:
            return type.read().strip() == "803"  # monitor mode
    except FileNotFoundError:
        log.warning("There is no interface with name %s", iface)
        return False


def set_monitor(iface: str):
    try:
        subprocess.run(["ip", "link", "set", iface, "down"], check=True)
        subprocess.run(["iw", "dev", iface, "set", "type", "monitor"], check=True)
        subprocess.run(["ip", "link", "set", iface, "up"], check=True)
    except subprocess.CalledProcessError as e:
        log.exception(f"Failed to set monitor mode")
        return False
    return is_monitor(iface)
