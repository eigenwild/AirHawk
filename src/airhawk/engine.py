from dataclasses import dataclass

# from psutil import net_if_addrs
from state import AppState


@dataclass
class Engine:
    def __init__(self, state: AppState):
        self.state = state

    def run(self):
        while True:
            print("select mode")
            choice = input(">").strip()
            if choice in ("q", "quit", "exit"):
                break
            self.dispatch(choice)

    def dispatch(self, choice: str) -> None:
        pass
