"""What counts as the text of an entry: one line that a person sees in full. A character a
page does not show but a model reads would let somebody hide an instruction in a sentence
that a second person approves."""

from __future__ import annotations

import re
import unicodedata

# Joiners and variation selectors belong to many emoji and change only how they look.
_DROPPED = dict.fromkeys((0x200C, 0x200D, 0xFE0E, 0xFE0F))
_REFUSED_CATEGORIES = frozenset({"Cc", "Cf", "Co", "Cs", "Zl", "Zp"})
# Shown as nothing, though their category does not say so.
_BLANK = re.compile(
    "[͏ᅟᅠ឴឵᠋-᠏⁥⠀ㅤ︀-️ﾠ"
    "￰-￸\U0001d173-\U0001d17a\U000e0000-\U000e0fff]")
# A line that names its own source reads like one of ours.
_SOURCE = re.compile(r"\s*[(\[{]\s*(organi[sz]ation|person|team|company|unternehmen|firma)\b",
                     re.IGNORECASE)

# The person asks for it herself: a request at the start of a sentence of a short message.
# Anything else is at most a proposal, so that no pasted text writes or deletes by itself.
MAX_ASKED = 300
_ASKED_RE = re.compile(
    r"(?:^|[.!?:;,\n])\s*(?:(?:und|and|also|ok|okay|bitte|please|bitte auch)[ ,]+)*"
    r"(?:(?:kannst|könntest|können|könnten) (?:du|sie) (?:dir|sich) (?:\w+ ){0,2}"
    r"(?:merken|notieren)|(?:(?:could|can) you (?:please )?)?"
    r"(?:merke? (?:dir|es dir)|merken sie sich|notiere? dir|notieren sie sich|"
    r"speicher\w* (?:dir|bitte|das|dass)|vergiss|vergessen sie|"
    r"remember|memorize|keep in mind|forget))\b", re.IGNORECASE)
_FENCE_RE = re.compile(r"^(```|~~~).*?(^\1|\Z)", re.MULTILINE | re.DOTALL)


def clean(text: str) -> str:
    """The text as it is stored: composed, trimmed, without the marks of emoji."""
    return unicodedata.normalize("NFC", text.translate(_DROPPED)).strip()


def visible(text: str) -> bool:
    return not _BLANK.search(text) and not any(
        unicodedata.category(c) in _REFUSED_CATEGORIES for c in text)


def acceptable(text: str) -> bool:
    return visible(text) and not _SOURCE.match(unicodedata.normalize("NFKC", text))


def plain(text: str) -> str:
    """One line for the block. Brackets of any width become round ones, so that no line
    closes the block or looks like its marks."""
    shown = "".join(c for c in text if c.isspace() or visible(c))
    out = " ".join(shown.split())
    for char in "[［【〔⟦":
        out = out.replace(char, "(")
    for char in "]］】〕⟧":
        out = out.replace(char, ")")
    return out


def own_words(message: str) -> str:
    """The message without what the person only shows: quoted lines (the chat puts excerpts
    of a conversation in front like that) and blocks of code."""
    text = _FENCE_RE.sub("", message)
    return "\n".join(x for x in text.splitlines()
                     if x.strip() and not x.lstrip().startswith(">")).strip()


def asks_to_keep(own: str) -> bool:
    """Whether the person asks in her own words to keep or to forget something."""
    return len(own) <= MAX_ASKED and bool(_ASKED_RE.search(own))
