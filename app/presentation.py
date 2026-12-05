"""Language and appearance settings for the browser interface."""
from pathlib import Path

from starlette.requests import Request

CATALOG = dict(
    line.split("\t", 1)
    for line in Path(__file__).with_name("messages.ar.tsv").read_text(encoding="utf-8").splitlines()
    if line
)


def language(request: Request) -> str:
    return "ar" if request.cookies.get("vscan_language") == "ar" else "en"


def theme(request: Request) -> str:
    return "light" if request.cookies.get("vscan_theme") == "light" else "dark"


def translate(request: Request, message: str) -> str:
    if language(request) == "en":
        return message
    if message.startswith("The scanner could not fetch this endpoint:"):
        return "تعذر على المحرك جلب نقطة النهاية."
    if message.startswith("Client-side JavaScript contains a pattern resembling "):
        return "رصد المحرك نمطًا قد يشير إلى سر في JavaScript لدى العميل. يلزم تأكيد المحلل."
    return CATALOG.get(message.casefold(), message)
