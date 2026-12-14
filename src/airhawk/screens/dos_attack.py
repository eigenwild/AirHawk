from airhawk.schemas import Network
from airhawk.screens.dos_running import DoSRunning
from airhawk.screens.network_scanner import NetworkScanner


class DoSAttack(NetworkScanner):
    status_title = "DoS Attack: select network"

    def on_network_selected(self, network: Network) -> None:
        self.app.switch_screen(
            DoSRunning(
                protocol=network.enc,
                bssid=network.bssid,
                essid=network.essid,
                channel=network.channel,
            )
        )
