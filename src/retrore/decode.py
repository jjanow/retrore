"""Decode typed records and tables from an export's initialized bytes, such as tables in a data segment."""

import re
from pathlib import Path

from .emulator import pascal_data_segment
from .image import M68K_FORMATS, image_units, read_map
from .search import _STRING_CODECS, SearchError, _expand, locate, resolve_address, segmented

MAX_ROWS = 4096
MAX_RECORD = 4096
_INTEGERS = {"u8": (1, False), "s8": (1, True), "u16": (2, False), "s16": (2, True), "u32": (4, False),
             "s32": (4, True)}
_SIZED = {"pstr", "cstr", "bytes", "pad"}
_FIELD = re.compile(r"(?:(?P<name>[A-Za-z_][A-Za-z0-9_]*)=)?(?P<type>[a-z0-9]+)(?::(?P<size>\d+))?")
_DS_ADDRESS = re.compile(r"\s*ds\s*:\s*([0-9a-fA-F]{1,4})\s*", re.IGNORECASE)

FIELD_HELP = ("comma-separated [NAME=]TYPE fields: u8 s8 u16 s16 u32 s32, far (offset then segment), near, "
              "pstr:N (Pascal string of up to N characters, N+1 bytes), cstr:N (zero-terminated in N bytes), "
              "bytes:N, pad:N")


class DecodeError(SearchError):
    """An invalid field list or a table outside the initialized bytes."""


def parse_fields(text: str) -> list[tuple[str, str, int]]:
    """Parse "hp=u8,name=pstr:15,far" into (name, type, size in bytes)."""
    if not isinstance(text, str) or not text.strip():
        raise DecodeError("give at least one field")
    fields, names = [], set()
    for index, part in enumerate(text.split(",")):
        match = _FIELD.fullmatch(part.strip())
        if match is None:
            raise DecodeError(f"invalid field {part.strip()!r}: {FIELD_HELP}")
        kind, size = match["type"], match["size"]
        if kind in _INTEGERS:
            if size is not None:
                raise DecodeError(f"{kind} takes no size")
            width = _INTEGERS[kind][0]
        elif kind in ("far", "near"):
            if size is not None:
                raise DecodeError(f"{kind} takes no size")
            width = 4 if kind == "far" else 2
        elif kind in _SIZED:
            if size is None or int(size) < 1:
                raise DecodeError(f"{kind} needs a size, such as {kind}:8")
            width = int(size) + (1 if kind == "pstr" else 0)
        else:
            raise DecodeError(f"unknown field type {kind!r}: {FIELD_HELP}")
        name = match["name"] or f"f{index}"
        if name in names:
            raise DecodeError(f"field name {name!r} is used twice")
        names.add(name)
        fields.append((name, kind, width))
    if sum(width for _, _, width in fields) > MAX_RECORD:
        raise DecodeError(f"records are limited to {MAX_RECORD} bytes")
    return fields


def data_segment(image: bytes, program: dict) -> int | None:
    """DS from the map, or Turbo Pascal's from its startup."""
    segments = program.get("initial_segments") or {}
    if isinstance(segments.get("ds"), int):
        return segments["ds"]
    if (program.get("compiler") or {}).get("family") == "Turbo Pascal":
        return pascal_data_segment(image, program)
    return None


def decode_table(export: Path, address: str, fields: str, *, count: int = 1, stride: int | None = None,
                 ds: int | None = None) -> dict:
    """Decode count records of the given fields starting at address, stride bytes apart."""
    layout = parse_fields(fields)
    size = sum(width for _, _, width in layout)
    stride = check_table(layout, count, stride)
    image = (export / "image.bin").read_bytes()
    program = read_map(export)
    units = image_units(program, len(image))
    image_format = program.get("format", "MZ")
    order = "big" if image_format in M68K_FORMATS else "little"
    codec = _STRING_CODECS.get(image_format, "latin-1")
    if ds is None and segmented(program):
        ds = data_segment(image, program)
    match = _DS_ADDRESS.fullmatch(address) if isinstance(address, str) else None
    if match is not None:
        if ds is None:
            raise DecodeError("ds: addresses need a data segment; pass one")
        start = ds * 16 + int(match[1], 16)
    else:
        start = resolve_address(program, units, _expand(export, address))["linear"]
    unit = next((unit for unit in units if unit.linear <= start < unit.linear + unit.file_size), None)
    if unit is None:
        memory_end = program.get("memory_end")
        if any(unit.linear <= start < unit.linear + unit.size for unit in units) or (
                type(memory_end) is int and units and units[0].linear <= start < memory_end):
            raise DecodeError(f"{address} is uninitialized memory, filled at run time; run the code that fills it "
                              "with `retrore call` or the Session API and read it there")
        raise DecodeError(f"{address} is not in the initialized bytes of an exported unit")
    end = start + stride * (count - 1) + size
    if end > unit.linear + unit.file_size:
        raise DecodeError(f"the table runs past the initialized bytes of unit {unit.name}")

    def place(linear: int) -> dict:
        return locate(program, units, linear)

    def read(linear: int, size: int) -> bytes:
        position = unit.image_offset + linear - unit.linear
        return image[position:position + size]

    rows = decode_records(read, start, layout, count, stride, ds=ds, place=place, order=order, codec=codec)
    return table_report(place(start), layout, count, stride, ds, rows)


def table_report(address: dict, layout: list, count: int, stride: int, ds: int | None, rows: list) -> dict:
    return {"address": address, "data_segment": ds, "record_size": sum(width for _, _, width in layout),
            "stride": stride, "count": count,
            "fields": [{"name": name, "type": kind, "size": width} for name, kind, width in layout if kind != "pad"],
            "rows": rows}


def check_table(layout: list, count: int, stride: int | None) -> int:
    """Validate count and stride for a parsed layout; return the stride."""
    if type(count) is not int or not 1 <= count <= MAX_ROWS:
        raise DecodeError(f"count must be between 1 and {MAX_ROWS}")
    stride = sum(width for _, _, width in layout) if stride is None else stride
    if type(stride) is not int or not 0 < stride <= 0x10000:
        raise DecodeError("stride must be a positive byte count")
    return stride


def decode_records(read, start: int, layout: list, count: int, stride: int, *, ds: int | None, place,
                   order: str = "little", codec: str = "cp437") -> list[dict]:
    """Decode records with read(linear, size) -> bytes; place(linear) -> location dict."""
    def pointer(segment: int, offset: int) -> dict:
        return {"pointer": f"{segment:04x}:{offset:04x}", "unit_address": place(segment * 16 + offset)["unit_address"]}

    rows = []
    for index in range(count):
        linear = start + index * stride
        values = {}
        position = linear
        for name, kind, width in layout:
            raw = read(position, width)
            if kind in _INTEGERS:
                values[name] = int.from_bytes(raw, order, signed=_INTEGERS[kind][1])
            elif kind == "far":
                offset, segment = int.from_bytes(raw[:2], "little"), int.from_bytes(raw[2:], "little")
                values[name] = pointer(segment, offset)
            elif kind == "near":
                offset = int.from_bytes(raw, order)
                values[name] = pointer(ds, offset) if ds is not None else {"pointer": f"{offset:04x}"}
            elif kind == "pstr":
                values[name] = raw[1:1 + min(raw[0], width - 1)].decode(codec, "replace")
                if raw[0] > width - 1:
                    values[f"{name}_length"] = raw[0]
            elif kind == "cstr":
                values[name] = raw.split(b"\0", 1)[0].decode(codec, "replace")
            elif kind == "bytes":
                values[name] = raw.hex()
            position += width
        rows.append({"address": place(linear), "values": values})
    return rows
