"""What counts as the text of an entry: one line that a person sees in full. A character a
page does not show but a model reads would let somebody hide an instruction in a sentence
that a second person approves."""

from __future__ import annotations

import hmac
import re
import unicodedata

# Joiners and variation selectors belong to many emoji and change only how they look.
_DROPPED = dict.fromkeys((0x200C, 0x200D, 0xFE0E, 0xFE0F))
_REFUSED_CATEGORIES = frozenset({"Cc", "Cf", "Co", "Cs", "Zl", "Zp"})
# Shown as nothing, though their category does not say so.
_BLANK = re.compile(
    "[͏ᅟᅠ឴឵᠋-᠏⁥⠀ㅤ︀-️ﾠ"
    "￰-￸\U0001d173-\U0001d17a\U000e0000-\U000e0fff]")
# Brackets that name a source the way our own lines do: "(organisation, binding)". A line may
# not hold one anywhere, nor start with the name of a team in brackets.
_SOURCE = re.compile(
    r"\(\s*(?:organi[sz]ation|person|company|unternehmen|firma)\s*[,)]|"
    r"\(\s*team\b[^)]*,\s*(?:binding|verbindlich)|^\W*\(\s*team\b", re.IGNORECASE)
# Opening marks by their category, but quotation marks.
_QUOTES = "\u201a\u201e"
# The person asks for it herself: her short message starts with the request. Anything else is
# at most a proposal, so that no pasted text writes or deletes by itself.
MAX_ASKED = 300
_OPENING = (r"\s*(?:(?:hallo|hi|hey|moin|guten (?:morgen|tag|abend)|ach|übrigens|und|and|also|ok|"
            r"okay|bitte|please|hello)\b[ ,.!]*){0,4}")
_ASKED_RE = re.compile(
    _OPENING +
    r"(?:(?:kannst|könntest|können|könnten) (?:du|sie) (?:dir|sich) (?:\w+ ){0,2}"
    r"(?:merken|notieren)|(?:(?:could|can) you (?:please )?)?"
    r"(?:merke? (?:dir|es dir)|merken sie sich|notiere? dir|notieren sie sich|"
    r"speicher\w* (?:dir|bitte|das|dass)|vergiss|vergessen sie|"
    r"remember|memorize|keep in mind|forget))\b", re.IGNORECASE)
# The requests to forget among them. "Vergiss nicht", "Vergiss auf keinen Fall" and "forget
# not" ask for the opposite: no negation up to the end of the first clause. Where this errs,
# an end is proposed instead of applied.
_FORGET_RE = re.compile(
    _OPENING + r"(?:(?:could|can) you (?:please )?)?(?:vergiss|vergessen sie|forget)\b"
    r"(?![^,:;.!?\n]{0,80}\b(?:nicht|nie|niemals|kein\w*|keinesfalls|not|never)\b)",
    re.IGNORECASE)
# Words of others in a message: a line of a conversation or the head of a mail ("Miriam: ...",
# "Von: ...", "Am ... schrieb ...:"), and a quotation of some length.
_SPEAKER_RE = re.compile(r"\s*(?:[-*•]\s*)?(?:\[[^\]]{1,30}\]\s*)?[^\W\d_][\w .'-]{0,38}"
                         r"(?:\s*\([^)]{1,20}\))?\s*:(?:\s|$)|.{0,120}\b(?:schrieb|wrote)\b.{0,80}:\s*$|"
                         r"\s*-{3,}")
_MARKS = "\"\u201c\u201d\u201e\u00ab\u00bb"
_QUOTED_RE = re.compile(f"[{_MARKS}]([^{_MARKS}]*)(?:[{_MARKS}]|\\Z)")
QUOTED = 20  # shorter is a name or a word
_FENCE_RE = re.compile(r"^(```|~~~).*?(^\1|\Z)", re.MULTILINE | re.DOTALL)


def clean(text: str) -> str:
    """The text as it is stored: composed, trimmed, without the marks of emoji."""
    return unicodedata.normalize("NFC", text.translate(_DROPPED)).strip()


def visible(text: str) -> bool:
    return not _BLANK.search(text) and not any(
        unicodedata.category(c) in _REFUSED_CATEGORIES for c in text)


def acceptable(text: str) -> bool:
    return visible(text) and not _SOURCE.search(_round(unicodedata.normalize("NFKC", text)))


def _round(text: str) -> str:
    """Every bracket of any form as a round one."""
    kinds = {"Ps": "(", "Pe": ")"}
    return "".join(c if c in _QUOTES else kinds.get(unicodedata.category(c), c) for c in text)


def plain(text: str) -> str:
    """One line for the block. Brackets of any width become round ones, so that no line
    closes the block or looks like its marks."""
    shown = "".join(c for c in text if c.isspace() or visible(c))
    return _round(" ".join(shown.split()))


def own_words(message: str) -> str:
    """The message without what the person only shows: quoted lines (the chat puts excerpts
    of a conversation in front like that) and blocks of code."""
    text = _FENCE_RE.sub("", message)
    # Only at line feeds, as the chat puts its marks: another separator inside a quoted line
    # must not free the rest of it.
    return "\n".join(x for x in text.split("\n")
                     if x.strip() and not x.lstrip().startswith(">")).strip()


def without_others(own: str) -> str:
    """The words of the person before the first ones that are not hers. What follows a line of a
    conversation or the head of a mail may be anybody's, so all of it goes."""
    lines = _QUOTED_RE.sub(
        lambda m: " " if len(m[1]) >= QUOTED else m[0], own).split("\n")
    for number, line in enumerate(lines):
        # One line alone may be hers ("Bitte: ..."); the first of several is a pasted text.
        if len(lines) > 1 and _SPEAKER_RE.match(line):
            return "\n".join(lines[:number]).strip()
    return "\n".join(lines).strip()


def said_plainly(own: str) -> bool:
    """A short message of one line without words of others: only this ends an entry without
    asking the person."""
    return len(own) <= MAX_ASKED and "\n" not in own and without_others(own) == own


def marks(own: str, key: bytes, run: int) -> list[int]:
    """Numbers for every `run` words in a row (a shorter message: for all of it), to tell
    whether two messages were copied from the same text (schema.sql, gather_note). They are
    made with a key of the installation, so they say nothing about the words to whoever reads
    the store. Characters nobody sees do not make a text another one."""
    shown = "".join(c for c in unicodedata.normalize("NFKC", own) if c.isspace() or visible(c))
    words = re.findall(r"\w+", shown.casefold())
    runs = {" ".join(words[i:i + run]) for i in range(max(1, len(words) - run + 1))}
    return sorted(int.from_bytes(hmac.digest(key, f"{run}:{r}".encode(), "sha256")[:8], "big",
                                 signed=True) for r in runs)[:1000]


# Somebody tells the platform what to know. That is a wish and no mention in passing: knowledge
# of the company is suggested in Mein Bereich, where an editor sees who wants it.
_STORE = (r"(?:nimm|nehmt|nehmen|trag\w*|speicher\w*|merk\w*|notier\w*|hinterleg\w*|ergänz\w*|"
          r"übern[ie]hm\w*|übernehmen|lern\w*|schreib\w*|füg\w*|leg\w*|add|store|save|remember|"
          r"record|note|learn|put|include|keep|update)")
_KNOWLEDGE = (r"(?:\w*wissen(?:s\w*)?|gedächtnis\w*|wissensbasis|wissensdatenbank|memory|"
              r"knowledge(?: base)?)")
_TELLS_RE = re.compile(rf"\b{_STORE}\b[^.!?\n]{{0,80}}\b{_KNOWLEDGE}\b|"
                       rf"\b{_KNOWLEDGE}\b[^.!?\n]{{0,60}}\b(?:{_STORE}|aufnehmen|eintragen|"
                       r"aufzunehmen|abspeichern|ablegen)\b|"
                       r"\b(?:ab (?:jetzt|sofort) gilt|from now on)\b[^\n]{0,20}:|"
                       r"\b(?:merk\w* (?:dir|euch)|merken sie sich|remember|memorize)\b"
                       r"[^\n]{0,40}(?::|\bdass\b|\bthat\b)|\bnote that\b", re.IGNORECASE)


def tells_to_know(own: str) -> bool:
    return bool(_TELLS_RE.search(own))


def asks_to_keep(own: str) -> bool:
    """Whether the person asks in her own words to keep or to forget something."""
    return len(own) <= MAX_ASKED and bool(_ASKED_RE.match(own))


def asks_to_forget(own: str) -> bool:
    """Whether she asks to forget something: only such a request deletes without asking back."""
    return asks_to_keep(own) and bool(_FORGET_RE.match(own))


# Where a clause is set off after a whole statement: "PDF only, there are no paper invoices".
# A mark between digits ("2,5", "1.000", "9-17") sets nothing off.
_SET_OFF_RE = re.compile(r"\s*[,;:.](?=\s)|\s*\(|\s+[-\u2013\u2014]\s")


def contains(one: str, other: str, least: int) -> bool:
    """Whether one of the two statements says the whole of the other first and only sets
    something off after it. Words in front ("we do not believe that ...") do not count, nor
    does a statement of fewer than `least` words."""
    short, long = sorted((" ".join(t.casefold().split()).rstrip(" .!?") for t in (one, other)),
                         key=len)
    return len(short.split()) >= least and long.startswith(short) \
        and (long == short or _SET_OFF_RE.match(long, len(short)) is not None)
