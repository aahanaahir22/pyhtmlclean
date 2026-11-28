"""Entity decoding and canonical escaping helpers."""

from __future__ import annotations

import html
from html.entities import html5 as _HTML5_ENTITIES

_MAX_DECIMAL_REFERENCE = "1114111"
_MAX_HEX_REFERENCE = "10ffff"


def _is_hex_digit(ch: str) -> bool:
    return ("0" <= ch <= "9") or ("a" <= ch <= "f") or ("A" <= ch <= "F")


def _cap_numeric_character_references(value: str) -> str:
    if "&#" not in value:
        return value
    out = []
    pos = 0
    size = len(value)
    while pos < size:
        amp = value.find("&#", pos)
        if amp == -1:
            out.append(value[pos:])
            break
        out.append(value[pos:amp])
        scan = amp + 2
        base = 10
        if scan < size and value[scan] in "xX":
            base = 16
            scan += 1
        digit_start = scan
        if base == 10:
            while scan < size and "0" <= value[scan] <= "9":
                scan += 1
        else:
            while scan < size and _is_hex_digit(value[scan]):
                scan += 1
        if scan == digit_start:
            out.append("&")
            pos = amp + 1
            continue
        digit_end = scan
        if scan < size and value[scan] == ";":
            scan += 1
        significant = value[digit_start:digit_end].lstrip("0") or "0"
        if base == 10:
            too_large = (
                len(significant) > len(_MAX_DECIMAL_REFERENCE)
                or (len(significant) == len(_MAX_DECIMAL_REFERENCE) and significant > _MAX_DECIMAL_REFERENCE)
            )
            if too_large:
                out.append("&#x110000;")
            else:
                out.append("&#" + significant + ";")
        else:
            folded = significant.lower()
            too_large = (
                len(folded) > len(_MAX_HEX_REFERENCE)
                or (len(folded) == len(_MAX_HEX_REFERENCE) and folded > _MAX_HEX_REFERENCE)
            )
            if too_large:
                out.append("&#x110000;")
            else:
                out.append("&#x" + folded + ";")
        pos = scan
    return "".join(out)


_NUMERIC_REFERENCE_REPLACEMENTS = {
    0x80: 0x20AC,
    0x82: 0x201A,
    0x83: 0x0192,
    0x84: 0x201E,
    0x85: 0x2026,
    0x86: 0x2020,
    0x87: 0x2021,
    0x88: 0x02C6,
    0x89: 0x2030,
    0x8A: 0x0160,
    0x8B: 0x2039,
    0x8C: 0x0152,
    0x8E: 0x017D,
    0x91: 0x2018,
    0x92: 0x2019,
    0x93: 0x201C,
    0x94: 0x201D,
    0x95: 0x2022,
    0x96: 0x2013,
    0x97: 0x2014,
    0x98: 0x02DC,
    0x99: 0x2122,
    0x9A: 0x0161,
    0x9B: 0x203A,
    0x9C: 0x0153,
    0x9E: 0x017E,
    0x9F: 0x0178,
}
_HTML5_ENTITY_MAX_LENGTH = max(len(name) for name in _HTML5_ENTITIES)


def _numeric_reference_character(number: int) -> str:
    if number == 0 or number > 0x10FFFF or 0xD800 <= number <= 0xDFFF:
        return "\ufffd"
    return chr(_NUMERIC_REFERENCE_REPLACEMENTS.get(number, number))


def decode_entities_attribute(value: str) -> str:
    """Decode character references once using HTML attribute-value rules."""

    capped = _cap_numeric_character_references(value)
    out = []
    pos = 0
    size = len(capped)
    while pos < size:
        amp = capped.find("&", pos)
        if amp == -1:
            out.append(capped[pos:])
            break
        out.append(capped[pos:amp])
        if amp + 1 < size and capped[amp + 1] == "#":
            scan = amp + 2
            base = 10
            if scan < size and capped[scan] in "xX":
                base = 16
                scan += 1
            digit_start = scan
            if base == 10:
                while scan < size and "0" <= capped[scan] <= "9":
                    scan += 1
            else:
                while scan < size and _is_hex_digit(capped[scan]):
                    scan += 1
            if scan == digit_start:
                out.append("&")
                pos = amp + 1
                continue
            digits = capped[digit_start:scan]
            if scan < size and capped[scan] == ";":
                scan += 1
            out.append(_numeric_reference_character(int(digits, base)))
            pos = scan
            continue

        limit = min(_HTML5_ENTITY_MAX_LENGTH, size - amp - 1)
        matched = ""
        for length in range(limit, 0, -1):
            candidate = capped[amp + 1:amp + 1 + length]
            if candidate in _HTML5_ENTITIES:
                matched = candidate
                break
        if not matched:
            out.append("&")
            pos = amp + 1
            continue
        end = amp + 1 + len(matched)
        if not matched.endswith(";") and end < size:
            following = capped[end]
            if following == "=" or (following.isascii() and following.isalnum()):
                out.append("&" + matched)
                pos = end
                continue
        out.append(_HTML5_ENTITIES[matched])
        pos = end
    return "".join(out)


def decode_entities_attribute_deep(value: str, rounds: int = 6) -> str:
    """Decode nested attribute-context references a small fixed number of times."""

    current = value
    for _ in range(rounds):
        if "&" not in current:
            break
        decoded = decode_entities_attribute(current)
        if decoded == current:
            break
        current = decoded
    return current


def decode_entities(value: str) -> str:
    """Decode HTML character references once, matching browser parsing."""

    return html.unescape(_cap_numeric_character_references(value))


def decode_entities_deep(value: str, rounds: int = 6) -> str:
    """Decode nested references a small fixed number of times.

    This is intentionally limited. It is used only for security decisions in
    URL and CSS values, never as a substitute for correct output escaping.
    """

    current = value
    for _ in range(rounds):
        if "&" not in current:
            break
        decoded = decode_entities(current)
        if decoded == current:
            break
        current = decoded
    return current


def escape_text(value: str) -> str:
    """Escape text for canonical HTML output."""

    return html.escape(value, quote=False)


def escape_attribute(value: str) -> str:
    """Escape an attribute value for canonical double-quoted output."""

    return html.escape(value, quote=True)
