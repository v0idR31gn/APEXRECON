"""Terminal color management and ANSI sanitization helpers."""

from dataclasses import dataclass
import re

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


@dataclass(frozen=True)
class Palette:
    """Terminal color codes with optional no-color mode."""

    red: str = "\033[31m"
    green: str = "\033[32m"
    yellow: str = "\033[33m"
    blue: str = "\033[34m"
    magenta: str = "\033[35m"
    cyan: str = "\033[36m"
    white: str = "\033[37m"
    bold: str = "\033[1m"
    reset: str = "\033[0m"


PLAIN_PALETTE = Palette(
    red="",
    green="",
    yellow="",
    blue="",
    magenta="",
    cyan="",
    white="",
    bold="",
    reset="",
)


def get_palette(no_color: bool = False) -> Palette:
    """Return an ANSI Palette or an empty-string Palette when `no_color` is True."""
    return PLAIN_PALETTE if no_color else Palette()


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from a string."""
    return ANSI_ESCAPE_RE.sub("", text)
