"""List the text strings stored in an export's file-backed units, with Ghidra references on request.

Encodings come from `search.ENCODINGS`: Python codecs decode directly, and the 8-bit home computer tables are
inverted from their encoders. Each byte belongs to at most one reported string.
"""

import re
import unicodedata
from bisect import bisect_right
from pathlib import Path

from .image import PC98_FORMAT
from .search import ENCODINGS, PLATFORM_ENCODINGS, SearchError, _load, _with_files, segmented

FORMS = ("pascal", "dollar", "zero", "plain")  # Most specific first: overlaps keep the earlier form.
DEFAULT_MIN_LENGTH = 4
DEFAULT_REFERENCE_LIMIT = 100  # Strings per page when references are requested.
MAX_REFERENCE_STRINGS = 500
MAX_REFERENCE_BYTES = 4096  # The xrefs query's size cap; longer strings are covered from their start.
REFERENCES_PER_STRING = 100

# Screen codes give a character to nearly every small byte value, so they are opt-in.
SCREEN_ENCODINGS = ("c64-screen", "c64-screen-shifted", "atari-screen")
# DOS prints `$`-terminated text with INT 21h AH=09h.
DOLLAR_FORMATS = ("MZ", PC98_FORMAT)

_CODECS = {"ascii": "ascii", "latin-1": "latin-1", "cp437": "cp437", "shift-jis": "cp932",
           "mac-roman": "mac_roman", "atascii": "ascii"}
_CONTROL_WHITESPACE = "\t\r\n"
_SHORTEST = 3  # Characters in the shortest string the scanner recognizes; --min-length filters afterwards.
_SJIS_TOKEN = rb"[\x81-\x9f\xe0-\xfc][\x40-\x7e\x80-\xfc]|[\x09\x0a\x0d\x20-\x7e\xa1-\xdf]"


def _is_text(char: str) -> bool:
    """Printable ASCII, or a non-ASCII letter, digit, punctuation mark, currency sign, or ideographic space.

    Box drawing, arrows, other symbols, and the no-break space (byte FF in cp437 and latin-1, a common fill)
    are left out: in binary data they are mostly noise.
    """
    if char.isascii():
        return 0x20 <= ord(char) <= 0x7E
    category = unicodedata.category(char)
    return category[0] in "LNP" or category == "Sc" or char == "\u3000"


def _byte_table(encoding: str) -> dict[int, str]:
    """Map each byte that is a text character in a single-byte encoding to that character."""
    table: dict[int, str] = {}
    codec = _CODECS.get(encoding)
    if codec is not None:
        for value in range(256):
            try:
                char = bytes([value]).decode(codec)
            except UnicodeDecodeError:
                continue
            if char in _CONTROL_WHITESPACE or _is_text(char):
                table[value] = char
        return table
    encode = ENCODINGS[encoding]
    for char in [chr(code) for code in range(0x20, 0x7F)] + ["£"]:
        for form in encode(char):
            if len(form) == 1:
                table.setdefault(form[0], char)
    return table


class _Decoder:
    """Find runs of text bytes and decode them in one encoding."""

    def __init__(self, encoding: str):
        self.encoding = encoding
        self.multibyte = encoding == "shift-jis"
        if self.multibyte:
            self.run = re.compile(b"(?:" + _SJIS_TOKEN + b")+")
            self.token = re.compile(_SJIS_TOKEN)
            self.zero_is_text = False
        else:
            self.table = _byte_table(encoding)
            self.zero_is_text = 0 in self.table
            allowed = b"".join(re.escape(bytes([value])) for value in sorted(self.table))
            self.run = re.compile(b"[" + allowed + b"]{" + str(_SHORTEST).encode() + b",}")

    def runs(self, image: bytes, start: int, end: int):
        """Yield (start, end) of maximal text runs in image[start:end]."""
        for match in self.run.finditer(image, start, end):
            if not self.multibyte:
                yield self._trim_zeros(image, match.start(), match.end())
                continue
            # A Shift-JIS pair can be unassigned; split the run there.
            position = run_start = match.start()
            while position < match.end():
                token = self.token.match(image, position, match.end())
                char = self.decode(image[token.start():token.end()])
                if char is None:
                    if position > run_start:
                        yield run_start, position
                    run_start = token.end()
                position = token.end()
            if position > run_start:
                yield run_start, position

    def _trim_zeros(self, image: bytes, start: int, end: int) -> tuple[int, int]:
        # Screen codes use byte 0 for @ or a space; a string never starts or ends on one.
        if self.zero_is_text:
            while start < end and image[start] == 0:
                start += 1
            while end > start and image[end - 1] == 0:
                end -= 1
        return start, end

    def decode(self, data: bytes) -> str | None:
        """Decode text bytes, or return None if any of them is not text in this encoding."""
        if not self.multibyte:
            chars = [self.table.get(value) for value in data]
            return None if None in chars else "".join(chars)
        try:
            text = data.decode("cp932")
        except UnicodeDecodeError:
            return None
        return text if all(char in _CONTROL_WHITESPACE or _is_text(char) for char in text) else None


_ASCII_WORD = re.compile(r"[A-Za-z]{3}")


def _is_kana(char: str) -> bool:
    return 0x3041 <= ord(char) <= 0x30FF or 0xFF66 <= ord(char) <= 0xFF9D


def _visible(text: str) -> int:
    return sum(char not in _CONTROL_WHITESPACE for char in text)


def _meaningful(text: str, multibyte: bool) -> bool:
    """Reject runs that are more likely code or tables than text. Minimum lengths apply after this.

    A string needs three characters besides tab, CR, and LF, two different ones, and three ASCII letters
    in a row. Single-byte encodings allow at most one non-ASCII character in four, since x86 opcodes such as
    8A and 8B decode as accented letters. A Shift-JIS string may instead hold two kana (kanji alone are
    common in decoded code bytes).
    """
    visible = [char for char in text if char not in _CONTROL_WHITESPACE]
    if len(visible) < _SHORTEST or len(set(visible) - {" "}) < 2:
        return False
    if multibyte:
        return bool(_ASCII_WORD.search(text)) or sum(map(_is_kana, visible)) >= 2
    return bool(_ASCII_WORD.search(text)) and 4 * sum(not char.isascii() for char in visible) <= len(visible)


def _pascal_chain(image: bytes, first: int, end: int) -> tuple[list[tuple[int, int]], int]:
    """Split [first, end) into back-to-back length-prefixed strings; return them and where the split stopped."""
    chain, position = [], first
    while position < end:
        length = image[position]
        if length == 0 or position + 1 + length > end:
            break
        chain.append((position, length))
        position += 1 + length
    return chain, position


def _candidates(image: bytes, start: int, end: int, decoder: _Decoder, dollar: bool) -> list[tuple]:
    """Return (start, size, body_offset, body_size, form, text) for each string of one encoding in a unit.

    A run is Pascal when length bytes split it exactly, the first one just before the run or as its first
    byte (a single string starting inside the run only when no zero follows), and at least one piece reads as
    text. Otherwise a final `$` on DOS makes it dollar-terminated, and a zero after the run zero-terminated. Failing that, length bytes that split a
    prefix of the run (Turbo Pascal stores constants right before the code that uses them) give Pascal
    strings and the rest of the run is read on its own. A prefix split that starts inside the run (a length
    byte that is itself a text character) counts only when the rest of the run does not read as text.
    """
    found = []

    def pascal(chain: list[tuple[int, int]]) -> bool:
        texts = [(position, length, decoder.decode(image[position + 1:position + 1 + length]))
                 for position, length in chain]
        texts = [row for row in texts if row[2] is not None and _meaningful(row[2], decoder.multibyte)]
        found.extend((position, 1 + length, 1, length, "pascal", text) for position, length, text in texts)
        return bool(texts)

    for run_start, run_end in decoder.runs(image, start, end):
        terminated = not decoder.zero_is_text and run_end < end and image[run_end] == 0
        before = _pascal_chain(image, run_start - 1, run_end) if run_start > start else ([], run_start)
        if before[0] and before[1] == run_end and pascal(before[0]):
            continue
        inside = _pascal_chain(image, run_start, run_end) if run_end - run_start > 1 else ([], run_start)
        # A zero-terminated run whose first character happens to equal the length of the rest stays zero.
        if (inside[0] and inside[1] == run_end and not (terminated and len(inside[0]) == 1)
                and pascal(inside[0])):
            continue
        if not terminated and before[0] and pascal(before[0]):
            run_start = before[1]
        elif not terminated and inside[0] and not _meaningful(
                decoder.decode(image[inside[1]:run_end]) or "", decoder.multibyte) and pascal(inside[0]):
            # A printable length byte starts the run; the rest must not read as text of its own.
            run_start = inside[1]
        text = decoder.decode(image[run_start:run_end])
        if text is None:
            continue
        if dollar and text.endswith("$") and _meaningful(text[:-1], decoder.multibyte):
            found.append((run_start, run_end - run_start, 0, run_end - run_start - 1, "dollar", text[:-1]))
        elif terminated:
            if _meaningful(text, decoder.multibyte):
                found.append((run_start, run_end - run_start + 1, 0, run_end - run_start, "zero", text))
        elif _meaningful(text, decoder.multibyte):
            found.append((run_start, run_end - run_start, 0, run_end - run_start, "plain", text))
    return found


def _check_options(encodings, forms, min_length, limit, offset) -> None:
    if encodings is not None and (not isinstance(encodings, (list, tuple)) or not encodings
                                  or any(name not in ENCODINGS for name in encodings)):
        raise SearchError(f"encodings must be a nonempty list chosen from {', '.join(ENCODINGS)}")
    if forms is not None and (not isinstance(forms, (list, tuple)) or not forms
                              or any(form not in FORMS for form in forms)):
        raise SearchError(f"forms must be a nonempty list chosen from {', '.join(FORMS)}")
    if type(min_length) is not int or not 1 <= min_length <= 255:
        raise SearchError("min_length must be an integer between 1 and 255")
    if type(offset) is not int or offset < 0 or (limit is not None and (type(limit) is not int or limit < 1)):
        raise SearchError("limit must be positive and offset nonnegative")


def find_strings(
    export: Path, *, unit: str | None = None, encodings: list[str] | None = None, min_length: int = DEFAULT_MIN_LENGTH,
    forms: list[str] | None = None, limit: int | None = None, offset: int = 0, file_offsets: bool = False,
) -> dict:
    """List strings in the file-backed bytes of each unit, in image order, one page at a time.

    Forms: `pascal` (a length byte, then exactly that many text bytes; back-to-back strings in one run are
    split), `dollar` (ending in `$`, DOS and PC-98 only), `zero` (followed by a zero byte), and `plain` (any
    other run). The address is the first stored byte (a Pascal string's length byte); `size` counts the stored
    bytes including the length byte or terminator, `length` the characters of `text`, which excludes both.
    """
    _check_options(encodings, forms, min_length, limit, offset)
    image, program, units = _load(export)
    image_format = program.get("format", "MZ")
    if encodings is None:
        encodings = [name for name in PLATFORM_ENCODINGS[image_format] if name not in SCREEN_ENCODINGS]
    encodings = list(dict.fromkeys(encodings))
    forms = list(dict.fromkeys(forms or FORMS))
    selected = units
    if unit is not None:
        selected = [item for item in units if item.name.casefold() == unit.casefold()]
        if not selected:
            raise SearchError(f"unknown unit {unit!r}")
    decoders = [_Decoder(name) for name in encodings]
    dollar = image_format in DOLLAR_FORMATS
    candidates = []
    for item in selected:
        start, end = item.image_offset, item.image_offset + item.file_size
        for rank, decoder in enumerate(decoders):
            for found in _candidates(image, start, end, decoder, dollar):
                candidates.append((*found, rank))
    # Keep each byte in one string: the most specific form, then the longest, then the first platform encoding.
    candidates.sort(key=lambda row: (FORMS.index(row[4]), -row[3], row[6], row[0]))
    taken = bytearray(len(image))
    kept = []
    for row in candidates:
        position, _, body, length = row[:4]
        span_start, span_end = position, position + body + length
        if taken.find(1, span_start, span_end) != -1:
            continue
        taken[span_start:span_end] = b"\x01" * (span_end - span_start)
        if row[4] in forms and _visible(row[5]) >= min_length:
            kept.append(row)
    kept.sort(key=lambda row: row[0])
    unit_starts = [item.image_offset for item in units]
    page = kept[offset:] if limit is None else kept[offset:offset + limit]
    records = []
    for position, size, _, _, form, text, rank in page:
        owner = units[bisect_right(unit_starts, position) - 1]
        records.append({**owner.location(position - owner.image_offset), "encoding": encodings[rank], "form": form,
                        "length": len(text), "size": size, "text": text})
    return {
        "unit": None if unit is None else selected[0].name, "encodings": encodings, "forms": forms,
        "min_length": min_length, "count": len(kept),
        "counts": {"encodings": {name: sum(1 for row in kept if encodings[row[6]] == name) for name in encodings},
                   "forms": {form: sum(1 for row in kept if row[4] == form) for form in forms}},
        "strings": _with_files(export, records) if file_offsets else records,
        "pagination": {"offset": offset, "total": len(kept), "returned": len(page),
                       "next_offset": offset + len(page) if offset + len(page) < len(kept) else None},
    }


def _code_segments(export: Path) -> list[str]:
    """Return the DOS segments an instruction's CS can hold: unit segments, their linked segments, and the
    root's load, entry, and relocated segments."""
    from .overlays import _root_code_segments
    image, program, units = _load(export)
    if not segmented(program):
        return []
    found = {unit.segment for unit in units if unit.segment is not None}
    for unit in program["units"]:
        found.update(unit["segment"] + offset // 16 for offset in unit.get("segment_offsets", ()))
    if program.get("format", "MZ") == "MZ" and program.get("entry"):
        found.update(_root_code_segments(image, program))
    return [f"{segment:04x}" for segment in sorted(found) if 0 <= segment <= 0xFFFF]


def string_references(report: dict, export: Path, project: Path, *, program: str | None = None,
                      timeout: float | None = None) -> dict:
    """Add Ghidra's references to each string on the page, and the instructions whose immediate operand holds
    its address, in one batch.

    `references` are the incoming references to any stored byte (a terminator aside). `immediates` are
    candidates Ghidra did not record: instructions whose immediate operand equals the string's first stored
    byte as an offset from CS or the tracked DS (DOS), or as an address (flat formats).
    """
    from .ghidra import query_batch
    from .queries import MAX_LOOKUPS
    rows = report["strings"]
    report["project"] = str(project)
    if not rows:
        report["referenced"] = report["with_immediates"] = 0
        return report
    requests = []
    for row in rows:
        # A terminator is not part of the text a reference points at.
        size = row["size"] - (1 if row["form"] in ("zero", "dollar") and row["size"] > 1 else 0)
        requests.append({"command": "xrefs", "address": row["unit_address"], "size": min(size, MAX_REFERENCE_BYTES),
                         "direction": "incoming", "fields": ["incoming"], "compact": True,
                         "limit": REFERENCES_PER_STRING})
    segments = _code_segments(export)
    for first in range(0, len(rows), MAX_LOOKUPS):
        request = {"command": "immediates", "addresses": [row["unit_address"] for row in rows[first:first + MAX_LOOKUPS]],
                   "compact": True, "limit": REFERENCES_PER_STRING}
        if segments:
            request["segments"] = segments
        requests.append(request)
    results = query_batch(project, requests, timeout=timeout, program=program)["results"]
    for row, result in zip(rows, results[:len(rows)], strict=True):
        if "error" in result:
            row["references_error"] = result["error"]
            continue
        found = result["result"]
        row["references"] = [
            {"from": ref["from"], "to": ref["to"], "type": ref["type"],
             "function": (ref.get("from_function") or {}).get("name")}
            for ref in found.get("incoming", ())
        ]
        row["reference_count"] = found.get("pagination", {}).get("incoming", {}).get("total", len(row["references"]))
    for index, result in enumerate(results[len(rows):]):
        chunk = rows[index * MAX_LOOKUPS:(index + 1) * MAX_LOOKUPS]
        if "error" in result:
            for row in chunk:
                row["immediates_error"] = result["error"]
            continue
        for row, found in zip(chunk, result["result"]["addresses"], strict=True):
            if "error" in found:
                row["immediates_error"] = found["error"]
                continue
            row["immediates"] = [
                {"from": site["address"], "instruction": site["instruction"], "segment": site["segment"],
                 "function": (site["function"] or {}).get("name")}
                for site in found["instructions"]
            ]
            row["immediate_count"] = found["total"]
    report["referenced"] = sum(1 for row in rows if row.get("reference_count"))
    report["with_immediates"] = sum(1 for row in rows if row.get("immediate_count"))
    return report


def strings_report(
    export: Path, *, unit: str | None = None, encodings: list[str] | None = None, min_length: int = DEFAULT_MIN_LENGTH,
    forms: list[str] | None = None, limit: int | None = None, offset: int = 0, file_offsets: bool = False,
    project: Path | None = None, program: str | None = None, timeout: float | None = None,
) -> dict:
    """find_strings, plus each listed string's references when a Ghidra project is given."""
    if project is not None:
        limit = DEFAULT_REFERENCE_LIMIT if limit is None else limit
        if type(limit) is int and limit > MAX_REFERENCE_STRINGS:
            raise SearchError(f"limit must be at most {MAX_REFERENCE_STRINGS} with a project")
    report = find_strings(export, unit=unit, encodings=encodings, min_length=min_length, forms=forms, limit=limit,
                          offset=offset, file_offsets=file_offsets)
    return report if project is None else string_references(report, export, project, program=program,
                                                                timeout=timeout)
