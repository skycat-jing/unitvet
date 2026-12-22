"""Parse systemd unit files into sections and key/value pairs.

systemd's own rules are followed where they matter for a review:

- Lines are ``Key=Value``; whitespace around ``=`` is trimmed from the value.
- Repeated keys are kept as a list, because systemd's semantics differ per key
  (list-valued keys append, scalar keys replace). The linter decides.
- ``#`` and ``;`` start a comment only at the beginning of a line.
- A trailing backslash continues a line.
- Section headers are ``[Section]``; keys before any section are kept in ``""``.
- Drop-in files (``*.conf`` in ``<unit>.d``) are parsed the same way and merged
  in the order given.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class Entry:
    key: str
    value: str
    section: str
    line: int
    raw: str


@dataclass
class Unit:
    path: str
    entries: List[Entry] = field(default_factory=list)
    sections: List[str] = field(default_factory=list)

    def values(self, key: str, section: Optional[str] = None) -> List[str]:
        out = []
        for entry in self.entries:
            if entry.key != key:
                continue
            if section is not None and entry.section != section:
                continue
            out.append(entry.value)
        return out

    def value(self, key: str, section: Optional[str] = None) -> Optional[str]:
        found = self.values(key, section)
        return found[-1] if found else None

    def entry(self, key: str, section: Optional[str] = None) -> Optional[Entry]:
        found = [e for e in self.entries if e.key == key and (section is None or e.section == section)]
        return found[-1] if found else None

    def has(self, key: str, section: Optional[str] = None) -> bool:
        return self.value(key, section) is not None

    def section_of(self, key: str) -> Optional[str]:
        entry = self.entry(key)
        return entry.section if entry else None


TRUE_VALUES = {"1", "yes", "true", "on", "y", "t"}
FALSE_VALUES = {"0", "no", "false", "off", "n", "f"}


def parse_bool(value: Optional[str]) -> Optional[bool]:
    if value is None:
        return None
    lowered = value.strip().lower()
    if lowered in TRUE_VALUES:
        return True
    if lowered in FALSE_VALUES:
        return False
    return None


def split_words(value: str) -> List[str]:
    """Split a systemd space-separated list, honouring quotes."""
    tokens: List[str] = []
    current = ""
    quote = None
    for char in value:
        if quote:
            if char == quote:
                quote = None
            else:
                current += char
            continue
        if char in ('"', "'"):
            quote = char
            continue
        if char.isspace():
            if current:
                tokens.append(current)
                current = ""
            continue
        current += char
    if current:
        tokens.append(current)
    return tokens


def parse_unit(path: str, text: str) -> Unit:
    unit = Unit(path=path)
    section = ""
    buffer = ""
    start_line = 0

    def flush(line: int, content: str) -> None:
        stripped = content.strip()
        if not stripped or stripped.startswith(("#", ";")):
            return
        if stripped.startswith("[") and stripped.endswith("]"):
            name = stripped[1:-1].strip()
            unit.sections.append(name)
            return
        if "=" not in stripped:
            return
        key, _, value = stripped.partition("=")
        key = key.strip()
        value = value.strip()
        if not key:
            return
        unit.entries.append(
            Entry(key=key, value=value, section=section, line=line, raw=content.strip())
        )

    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not buffer:
            start_line = number
            if stripped.startswith("[") and stripped.endswith("]"):
                section = stripped[1:-1].strip()
                if section not in unit.sections:
                    unit.sections.append(section)
                continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1].rstrip() + " "
            continue
        flush(start_line, (buffer + stripped) if buffer else stripped)
        buffer = ""
    if buffer.strip():
        flush(start_line, buffer)
    return unit


def merge(base: Unit, dropins: Sequence[Unit]) -> Unit:
    """Apply drop-ins over a base unit the way systemd does for a review.

    List-valued keys accumulate; scalar keys take the last assignment. This
    keeps both the base and the drop-in visible, which is what a reviewer needs
    to see when a hardening setting is overridden back to an unsafe value.
    """
    merged = Unit(path=base.path, entries=list(base.entries), sections=list(base.sections))
    for dropin in dropins:
        for entry in dropin.entries:
            merged.entries.append(entry)
        for name in dropin.sections:
            if name not in merged.sections:
                merged.sections.append(name)
    return merged


def service_sections(unit: Unit) -> List[str]:
    return [s for s in unit.sections if s == "Service"]
