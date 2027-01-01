"""The last lines of an app, without the secrets and the people that may be in them.

Unlike the diagnostics, this is free text, so things have to be taken out of it. It takes out too
much rather than too little: whatever follows a word like "password" or "token" on the same line
goes, and so does every long run of letters and digits. What no rule can know is a secret that
looks like an ordinary word, so a real box only shows the lines to a paired computer.
"""

from __future__ import annotations

import json
import re
import unicodedata
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from bastion_core.diagnostics import _utc
from bastion_core.models import ServiceId

REDACTED = "[redacted]"
MAX_LINES = 200
LINE_CHARS = 400
TOTAL_CHARS = 48 * 1024
# A line of this length was cut by the agent (`LINE_CHARS` there), maybe in the middle of a secret.
CUT_BY_AGENT = 4096
MAX_FILE_BYTES = 4 * 1024 * 1024

ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])")
KEY_BEGINS = re.compile(r"(?<!-)-{3,} ?BEGIN\b")
KEY_ENDS = re.compile(r"--- ?END\b.*?-{3,}")
KEY_IN_A_LINE = re.compile(rf"{KEY_BEGINS.pattern}.*?{KEY_ENDS.pattern}")
KEY_LINE = re.compile(r"[A-Za-z0-9+/=]*|(?:Proc-Type|DEK-Info|Comment|Version): .*")
SECRET_WORD = re.compile(
    r"pass(?:word|wd|w|phrase|code|key|e?\b|_)|pwd|secret|token|bearer|authori[sz]ation|credential|cookie"
    r"|session|signature|api[-_ ]?key|(?:private|access|encryption|master|recovery)[-_ ]?key"
    r"|(?:recovery|backup|security|verification)[-_ ]?(?:code|phrase)|csrf|xsrf|mnemonic"
    r"|(?<![a-z0-9])(?:pw|psk|sid|seed)(?![a-z0-9])"
    r"|jwt|totp|\botp|senha|segredo|palavra[-_ ]?(?:passe|chave)|contrase|passwort|kennwort",
    re.IGNORECASE,
)
# What follows these only goes when it is given as a value.
NAMED_VALUE = re.compile(
    r"(?<![A-Za-z0-9])((?:user|login|account|utilizador|e-?mail|key|pin|auth"
    r"|(?:2fa|auth|login|setup|pairing)[-_ ]?code)(?:[-_]?(?:name|id))?\\*[\"']?\s*[:=]\s*)"
    r"(\\+\".*?(?:\\+\"|$)|\"(?:[^\"\\]|\\.)*\"?|'[^']*'?|[^\s,;&]+)",
    re.IGNORECASE,
)
BASIC = re.compile(r"\b(basic|digest)\s+\S+", re.IGNORECASE)
# Links that let in whoever has them: a shared folder, a call, a monitor, an invitation.
LINK = re.compile(
    r"(/(?:s|p|shared?|publicpreview|public\.php/(?:web)?dav(?:/files)?|call|push|sends?(?:/access)?"
    r"|invit(?:e|ation)s?|verify|confirm|reset|activate)/)[^\s\"'<>?]+",
    re.IGNORECASE,
)
# As bcrypt, argon2 and the files of Unix write the hash of a password.
HASH = re.compile(r"\$[0-9A-Za-z-]{1,16}\$[^\s\"']+")
PHONE = re.compile(r"\+[1-9][0-9 ().-]{7,}[0-9]")
QUERY = re.compile(r"\?[^\s\"'<>]+")
IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
IPV4_IN_NAME = re.compile(r"(?<!\d)\d{1,3}([-_])\d{1,3}\1\d{1,3}\1\d{1,3}(?!\d)")
# IPv6, MAC addresses and fingerprints. A time has two colons at most, or three.
COLONS = re.compile(r"(?<![0-9A-Za-z_])[0-9A-Fa-f:]{2,}(?:%\w+)?")
MAC_WITH_DASHES = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}(?![0-9A-Za-z])")
ITEM = re.compile(r"\s+\S|[-*\u2022]|\d+[.)]\s")
RUN = re.compile(r"[A-Za-z0-9+/=_~-]{16,}")
CASE_CHANGE = re.compile(r"[a-z][A-Z]")

Status = Literal["ok", "empty", "off", "unavailable", "sandbox"]


class AppLogs(BaseModel):
    """`off`: the app is not installed. `unavailable`: the agent did not give any lines."""

    service: ServiceId
    status: Status
    collected_at: datetime | None = None
    truncated: bool = False
    lines: list[str] = []


def _looks_made_up(run: re.Match[str]) -> str:
    """Hide a run of characters that looks like a key, and keep names, dates and short paths."""
    text = run[0]
    digits = sum(c.isdigit() for c in text)
    lower, upper = any(c.islower() for c in text), any(c.isupper() for c in text)
    if any(len(part) >= 32 for part in text.split("/")):
        return REDACTED
    if "/" in text:  # in base64 too
        return REDACTED if digits and lower and upper else text
    mixed = digits >= 3 and sum(c.isalpha() for c in text) >= 3
    shouted = upper and not lower and text.isalnum()  # base32 may have no digits
    if mixed or shouted or (digits and lower and upper) or len(CASE_CHANGE.findall(text)) >= 5:
        return REDACTED
    return text


def _without_word(token: re.Match[str]) -> str:
    """Anything with an @: an address, or a URL with a password in it."""
    return REDACTED if "@" in token[0] or "%40" in token[0] else token[0]


def _without_colons(run: re.Match[str]) -> str:
    return REDACTED if "::" in run[0] or run[0].count(":") >= 4 else run[0]


def _clean(line: str) -> str:
    """Nothing invisible: it would hide a secret from the rules, or change how the line is read."""
    line = unicodedata.normalize("NFKC", ANSI.sub("", line))
    spaced = (" " if c in "\t\r\x0b\x0c\u2028\u2029\x85" else c for c in line)
    return "".join(c for c in spaced if c == " " or c.isprintable())


def _without_half(line: str) -> str:
    """Cut a line that is too long before its last word: half a secret may not look like one."""
    if len(line) < CUT_BY_AGENT:
        return line
    return (line[:CUT_BY_AGENT].rsplit(None, 1)[:-1] or [""])[0] + f" {REDACTED}"


def _redact_line(line: str) -> tuple[str, bool]:
    """The line, and whether the next one holds the value that this one announces."""
    announces = False
    if found := SECRET_WORD.search(line):
        rest = line[found.end() :].strip(" \"'")
        announces = rest in ("", "s", ":|", ": |", ":>", ": >") or rest.endswith((":", "="))
        kept = found.end()
        for run in RUN.finditer(line):
            # The word is part of a key, by chance: what is before it is part of the key too.
            if run.start() < kept <= run.end() and _looks_made_up(run) == REDACTED:
                kept, rest = run.start(), run[0]
        line = line[:kept].rstrip() + (f" {REDACTED}" if rest else "")
    line = re.sub(r"\S+", _without_word, line)
    line = NAMED_VALUE.sub(rf"\1{REDACTED}", line)
    line = BASIC.sub(rf"\1 {REDACTED}", line)
    line = HASH.sub(REDACTED, line)
    line = PHONE.sub(REDACTED, line)
    line = LINK.sub(rf"\1{REDACTED}", line)
    line = QUERY.sub(f"?{REDACTED}", line)
    line = MAC_WITH_DASHES.sub(REDACTED, line)
    line = IPV4_IN_NAME.sub(REDACTED, line)
    line = IPV4.sub(REDACTED, line)
    line = COLONS.sub(_without_colons, line)
    return RUN.sub(_looks_made_up, line), announces


def _without_keys(lines: list[str]) -> list[str]:
    """Each private key becomes one line. Only lines that can be part of one go with it: an app
    writes down the address it is asked for, and one with BEGIN in it must not hide the rest."""
    kept: list[str] = []
    began, inside = False, True  # its first lines may be older than these
    for line in lines:
        bare = line.strip()
        if inside and KEY_LINE.fullmatch(bare):
            if not began:
                kept.append(line)
            continue
        if inside and bare.startswith("---") and (end := KEY_ENDS.search(bare)):
            kept = kept if began else [REDACTED]
            kept[-1] += bare[end.end() :]
            began = inside = False
            continue
        line = KEY_IN_A_LINE.sub(REDACTED, line)
        begin = KEY_BEGINS.search(line)
        began = inside = begin is not None
        kept.append(line[: begin.start()] + REDACTED if begin else line)
    return kept


def redact(lines: list[str], *, older: bool = False) -> list[str]:
    """The same lines with what is secret or personal replaced. The order of the steps matters:
    a line is cleaned before it is searched, and searched before it is shortened.

    With `older` there were lines before these, and the last of them may have announced a secret.
    """
    # Twice, because one letter may become 18 when it is cleaned.
    whole = [_without_half(_clean(_without_half(line))) for line in lines]
    shown = []
    hide_next, hide_items = older, False
    for line in _without_keys(whole):
        clean, announces = _redact_line(line)
        if not line.strip():
            shown.append(clean)
            continue
        item = ITEM.match(line) is not None
        hidden = hide_next or (hide_items and item)
        shown.append(REDACTED if hidden else clean)
        # A list goes on for as long as its lines look like it.
        hide_next, hide_items = announces, hidden and item
    return shown


def _shorten(lines: list[str]) -> tuple[list[str], bool]:
    """The newest lines that fit, each with an end, and whether anything was left out."""
    kept: list[str] = []
    room = TOTAL_CHARS
    for line in reversed(lines[-MAX_LINES:]):
        short = line if len(line) <= LINE_CHARS else f"{line[:LINE_CHARS]}…"
        room -= len(short) + 1
        if room < 0:
            break
        kept.append(short)
    kept.reverse()
    return kept, len(kept) < len(lines) or any(len(line) > LINE_CHARS for line in lines)


def _read(path: Path) -> dict[str, Any] | None:
    try:
        with path.open("rb") as file:
            said = json.loads(file.read(MAX_FILE_BYTES))
    except (OSError, ValueError, RecursionError):
        return None
    return said if isinstance(said, dict) and isinstance(said.get("apps"), dict) else None


def read_logs(path: Path, service: ServiceId) -> AppLogs:
    """What the agent last collected of one app. An agent up to 1.12.0 does not collect it."""
    said = _read(path)
    collected_at = _utc(said.get("collected_at")) if said else None
    if said is None or collected_at is None:
        return AppLogs(service=service, status="unavailable")
    if service not in said["apps"]:
        return AppLogs(service=service, status="off", collected_at=collected_at)
    app = said["apps"][service]
    lines = app.get("lines") if isinstance(app, dict) else None
    if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines):
        return AppLogs(service=service, status="unavailable", collected_at=collected_at)
    # Each limit again here: the agent is not the one that answers the network.
    older = len(lines) > MAX_LINES or app.get("cut") is True
    shown, cut = _shorten(redact(lines[-MAX_LINES:], older=older))
    return AppLogs(
        service=service,
        status="ok" if any(line.strip() for line in shown) else "empty",
        collected_at=collected_at,
        truncated=cut or older,
        lines=shown,
    )
