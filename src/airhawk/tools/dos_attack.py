from typing import TYPE_CHECKING

from textual.screen import Screen

if TYPE_CHECKING:
    from airhawk.engine import AirhawkApp


class DoSAttack(Screen):
    app: AirhawkApp

    def __init__(self):
        super().__init__()
