from airhawk.schemas import Network
from airhawk.screens.attack import AttackScreen
from airhawk.screens.network_scanner import NetworkScanner


class PacketSniffing(NetworkScanner):
    status_title = "Packet Sniffing: select network"

    def on_network_selected(self, network: Network) -> None:
        self.app.switch_screen(
            AttackScreen(
                protocol=network.enc,
                bssid=network.bssid,
                essid=network.essid,
                channel=network.channel,
            )
        )
