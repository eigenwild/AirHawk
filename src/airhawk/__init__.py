from airhawk.engine import AirhawkApp
from airhawk.logging_config import setup_logging


def main():
    setup_logging()
    AirhawkApp().run()


if __name__ == "__main__":
    main()
