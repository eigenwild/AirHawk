from airhawk.engine import AirhawkApp
from airhawk.logging_config import setup_logging
from airhawk.state import AppState


def main():
    setup_logging()
    state = AppState()
    AirhawkApp(state).run()


if __name__ == "__main__":
    main()
