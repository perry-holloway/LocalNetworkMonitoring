from dataclasses import dataclass
import re


@dataclass(frozen=True)
class Event:
    raw: str
    event_id: str
    name: str
    severity: int
    fields: dict[str, str]


_FIELD = re.compile(r"(?:^|\s)([A-Za-z][A-Za-z0-9_]*)=")


def _split_header(text: str) -> list[str]:
    parts, current, escaped = [], [], False
    for char in text:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == "|" and len(parts) < 7:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    return parts


def _extension(text: str) -> dict[str, str]:
    matches = list(_FIELD.finditer(text))
    fields: dict[str, str] = {}
    for i, match in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        fields[match.group(1)] = text[match.end():end].strip().replace(r"\=", "=")
    return fields


def parse(message: str) -> Event | None:
    start = message.find("CEF:")
    if start < 0:
        return None
    parts = _split_header(message[start:])
    if len(parts) < 8:
        return None
    try:
        severity = int(parts[6])
    except ValueError:
        severity = 0
    return Event(message, parts[4], parts[5], severity, _extension(parts[7]))

