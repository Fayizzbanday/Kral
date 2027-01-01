import datetime
import sys

CODES = {
    "bold": "1",
    "dim": "2",
    "red": "31",
    "green": "32",
    "yellow": "33",
    "blue": "34",
    "magenta": "35",
    "cyan": "36",
    "gray": "90",
    "redBold": "1;31",
    "yellowBold": "1;33",
    "greenBold": "1;32",
    "cyanBold": "1;36",
}


def severity_key(severity):
    if severity == "critical":
        return "redBold"
    if severity == "high":
        return "red"
    if severity == "medium":
        return "yellow"
    if severity == "low":
        return "cyan"
    if severity == "info":
        return "gray"
    return "bold"


class Output:
    def __init__(self, color):
        self.color = color

    def paint(self, key, text):
        if not self.color:
            return text
        return f"\x1b[{CODES[key]}m{text}\x1b[0m"

    def bold(self, text):
        return self.paint("bold", text)

    def dim(self, text):
        return self.paint("dim", text)

    def red(self, text):
        return self.paint("red", text)

    def green(self, text):
        return self.paint("green", text)

    def yellow(self, text):
        return self.paint("yellow", text)

    def cyan(self, text):
        return self.paint("cyan", text)

    def magenta(self, text):
        return self.paint("magenta", text)

    def gray(self, text):
        return self.paint("gray", text)

    def severity(self, severity):
        return self.paint(severity_key(severity), severity.upper())

    def print(self, line=""):
        sys.stdout.write(f"{line}\n")

    def error(self, line):
        sys.stderr.write(f"{line}\n")


def truncate(text, maximum):
    single = " ".join(str(text or "").split())
    if len(single) <= maximum:
        return single
    return single[:max(1, maximum - 1)] + "…"


def _pad_end(text, width):
    return text if len(text) >= width else text + " " * (width - len(text))


def render_table(header, rows):
    widths = [
        max([len(heading)] + [len(str(row[column])) if column < len(row) else 0 for row in rows])
        for column, heading in enumerate(header)
    ]

    def format_row(cells):
        return "  ".join(_pad_end(str(cell) if cell is not None else "", widths[index]) for index, cell in enumerate(cells)).rstrip()

    separator = "  ".join("-" * width for width in widths)
    return [format_row(header), separator] + [format_row(row) for row in rows]


def format_datetime(iso):
    if not iso:
        return "—"
    try:
        date = datetime.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return iso
    return date.astimezone().strftime("%Y-%m-%d %H:%M")


def format_date(iso):
    if not iso:
        return "—"
    try:
        date = datetime.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return iso
    return date.astimezone().strftime("%Y-%m-%d")


def short_id(identifier):
    return identifier[:8]


def indent_block(text, prefix="  "):
    return [f"{prefix}{line}" for line in str(text).replace("\r\n", "\n").split("\n")]
