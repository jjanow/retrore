import json

import pytest

from retrore.cli import main
from retrore.decode import DecodeError, decode_table, parse_fields
from retrore.mcp import call_tool


def _export(tmp_path, *, compiler=True):
    """A root unit at segment 0 whose data segment 0002 (linear 0x20) holds a small table."""
    image = bytearray(0x60)
    image[0:5] = bytes.fromhex("9a 1000 0000")  # call far 0000:0010
    image[0x10:0x15] = bytes.fromhex("ba 0200 8eda")  # mov dx,0002 / mov ds,dx
    records = (b"\x05Alpha" + b"\0" * 3, b"\x03Bob" + b"\0" * 5)
    for index, (name, hp) in enumerate(zip(records, (7, -2))):
        base = 0x20 + index * 14
        image[base] = 1 + index
        image[base + 1:base + 3] = hp.to_bytes(2, "little", signed=True)
        image[base + 3:base + 12] = name
        image[base + 12:base + 14] = (0x0030 + index).to_bytes(2, "little")
    image[0x40:0x44] = bytes.fromhex("1000 0000")  # far pointer 0000:0010
    image[0x44:0x4a] = b"text\0x"
    program = {"format": "MZ", "program": "DATA.EXE", "entry": {"segment": 0, "offset": 0, "linear": 0},
               "stack": {"segment": 0, "offset": 0x100, "linear": 0x100}, "relocation_count": 0,
               "relocations": [], "stubs": [], "calls": [],
               "memory_end": 0x80,
               "units": [{"name": "root", "segment": 0, "linear": 0, "image_offset": 0, "size": 0x60}]}
    if compiler:
        program["compiler"] = {"family": "Turbo Pascal", "version": "6.0", "evidence": "System unit startup"}
    (tmp_path / "map.json").write_text(json.dumps(program), encoding="utf-8")
    (tmp_path / "image.bin").write_bytes(bytes(image))
    return tmp_path


def test_decodes_records_in_the_pascal_data_segment(tmp_path, capsys):
    export = _export(tmp_path)
    report = decode_table(export, "ds:0", "id=u8,hp=s16,name=pstr:8,next=near", count=2)
    assert report["data_segment"] == 2 and report["record_size"] == 14
    assert [row["values"]["name"] for row in report["rows"]] == ["Alpha", "Bob"]
    assert [row["values"]["hp"] for row in report["rows"]] == [7, -2]
    assert report["rows"][1]["values"]["next"] == {"pointer": "0002:0031", "unit_address": "root:0051"}
    assert report["rows"][1]["address"]["unit_address"] == "root:002e"
    tail = decode_table(export, "root:40", "target=far,s=cstr:6")["rows"][0]["values"]
    assert tail == {"target": {"pointer": "0000:0010", "unit_address": "root:0010"}, "s": "text"}
    assert main(["decode", "ds:0", "--export", str(export), "--fields", "id=u8,pad:2,name=pstr:8",
                 "--count", "2", "--stride", "14"]) == 0
    assert "id=2  name='Bob'" in capsys.readouterr().out
    result = call_tool("decode", {"export": str(export), "address": "ds:0", "fields": "u8", "count": 2,
                                  "stride": 14})["structuredContent"]
    assert [row["values"]["f0"] for row in result["rows"]] == [1, 2]


def test_decode_errors(tmp_path):
    export = _export(tmp_path, compiler=False)
    with pytest.raises(DecodeError, match="need a data segment"):
        decode_table(export, "ds:0", "u8")
    assert decode_table(export, "ds:0", "u8", ds=2)["rows"][0]["values"]["f0"] == 1
    with pytest.raises(DecodeError, match="uninitialized"):
        decode_table(export, "0007:0", "u8")
    with pytest.raises(DecodeError, match="runs past"):
        decode_table(export, "root:5f", "u16")
    for fields, message in (("u8:2", "takes no size"), ("pstr", "needs a size"), ("x=u8,x=u8", "used twice"),
                            ("float", "unknown field type")):
        with pytest.raises(DecodeError, match=message):
            parse_fields(fields)
