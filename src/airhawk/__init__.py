from airhawk.engine import Engine
from airhawk.state import AppState


def main():
    state = AppState()
    Engine(state).run()


if __name__ == "__main__":
    main()
