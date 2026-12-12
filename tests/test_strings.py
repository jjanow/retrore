import json
import os
from struct import pack_into

import pytest

from retrore.cli import main
from retrore.mcp import call_tool


def _mz(image: bytes, relocations=()) -> bytes:
    header = bytearray(48)
    file_size = len(header) + len(image)
    pack_into("<2s13H", header, 0, b"MZ", file_size % 512, (file_size + 511) // 512, len(relocations), 3, 0, 0,
              0x40, 0x3E, 0, 0, 0, 0x1C, 0)
    for index, offset in enumerate(relocations):
        pack_into("<2H", header, 0x1C + 4 * index, offset, 0)
    return bytes(header) + image


def _export(tmp_path, name: str, data: bytes, *options: str):
    source, export = tmp_path / name, tmp_path / f"{name}.export"
    source.write_bytes(data)
    assert main(["load", str(source), *options, "-o", str(export)]) == 0
    return export


def _dos_export(tmp_path):
    image = bytearray(b"\xc3" + b"\xff" * 0x17F)
    image[0x20:0x30] = b"\x0cPascal Hello\x55\x89\xe5"  # Turbo Pascal: a constant right before push bp; mov bp,sp
    image[0x40:0x4c] = b"Zero string\x00"
    image[0x50:0x5a] = b"Print me$\xff"
    image[0x60:0x71] = b"\x01\x02plain text run\xff"
    image[0x80:0x8d] = b"\x05First\x06Second"
    # Back-to-back constants whose length bytes (0x21, "!") are themselves text
    image[0x90:0xd4] = b"\x21A packed constant: 33 characters!\x21and another of 33 characters too!"
    image[0xe0:0xed] = b"Ch\x83teau fort\x00"  # cp437 a-circumflex
    image[0xf0:0xf6] = b"Wow!\x00\xff"
    image[0x100:0x10a] = b"----------"
    image[0x110:0x118] = b"\x8b\x46\xfc\x8a\x46\x89\x46\xfe"  # x86 code that decodes as cp437 letters
    return _export(tmp_path, "strings.exe", _mz(bytes(image)))


def _rows(report):
    return [(row["unit_address"], row["form"], row["text"]) for row in report["strings"]]


def test_strings_reads_each_dos_form_once(tmp_path):
    export = _dos_export(tmp_path)
    report = call_tool("strings", {"export": str(export)})["structuredContent"]
    assert report["encodings"] == ["cp437"]
    assert _rows(report) == [
        ("root:0020", "pascal", "Pascal Hello"),
        ("root:0040", "zero", "Zero string"),
        ("root:0050", "dollar", "Print me"),
        ("root:0062", "plain", "plain text run"),
        ("root:0080", "pascal", "First"),
        ("root:0086", "pascal", "Second"),
        ("root:0090", "pascal", "A packed constant: 33 characters!"),
        ("root:00b2", "pascal", "and another of 33 characters too!"),
        ("root:00e0", "zero", "Château fort"),
        ("root:00f0", "zero", "Wow!"),
    ]
    first = report["strings"][0]
    assert (first["address"], first["linear"], first["length"], first["size"]) == ("1000:0020", 0x10020, 12, 13)
    assert report["strings"][1]["size"] == 12 and report["strings"][2]["size"] == 9
    assert report["counts"] == {"encodings": {"cp437": 10}, "forms": {"pascal": 5, "zero": 3, "dollar": 1, "plain": 1}}
    assert report["pagination"] == {"offset": 0, "total": 10, "returned": 10, "next_offset": None}


def test_strings_filters_and_pages(tmp_path):
    export = _dos_export(tmp_path)
    longer = call_tool("strings", {"export": str(export), "min_length": 5})["structuredContent"]
    assert "Wow!" not in [row["text"] for row in longer["strings"]] and longer["count"] == 9
    pascal = call_tool("strings", {"export": str(export), "forms": ["pascal"], "limit": 2, "offset": 1,
                                   "file_offsets": True})["structuredContent"]
    assert _rows(pascal) == [("root:0080", "pascal", "First"), ("root:0086", "pascal", "Second")]
    assert pascal["pagination"] == {"offset": 1, "total": 5, "returned": 2, "next_offset": 3}
    assert pascal["strings"][0]["file"]["offset"] == 0x30 + 0x80
    unit = call_tool("strings", {"export": str(export), "unit": "ROOT", "limit": 1})["structuredContent"]
    assert unit["unit"] == "root" and unit["count"] == 10
    for arguments, message in (
        ({"unit": "nope"}, "unknown unit"), ({"forms": ["cstring"]}, "forms must be"),
        ({"encodings": ["ebcdic"]}, "encodings must be"), ({"min_length": 0}, "min_length must be"),
        ({"offset": -1}, "offset nonnegative"), ({"timeout": 5}, "require project"),
    ):
        result = call_tool("strings", {"export": str(export), **arguments})
        assert result["isError"] and message in result["structuredContent"]["error"]["message"], arguments


def test_strings_cli_matches_mcp(tmp_path, capsys):
    export = _dos_export(tmp_path)
    capsys.readouterr()
    assert main(["strings", "--export", str(export), "--form", "zero", "--form", "dollar", "--json"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed == call_tool("strings", {"export": str(export), "forms": ["zero", "dollar"]})["structuredContent"]
    assert main(["strings", "--export", str(export), "--limit", "2"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "10 strings in cp437",
        'root:0020  "Pascal Hello"  pascal',
        'root:0040  "Zero string"  zero',
        "Continue with --offset 2 (or use --json and --limit).",
    ]


def _prg(address: int, payload: bytes) -> bytes:
    return address.to_bytes(2, "little") + payload


def test_strings_reads_petscii_encodings_and_screen_codes_on_request(tmp_path):
    payload = bytearray(b"\x60" + b"\xff" * 0x5F)
    payload[0x10:0x1a] = b"HELLO C64\x00"
    payload[0x20:0x2c] = b"\xc8ELLO \xd7ORLD\x00"  # Shifted PETSCII: capitals at $C1-$DA, lowercase at $41-$5A
    payload[0x30:0x36] = bytes([8, 5, 12, 12, 15, 0xFF])  # HELLO in screen codes
    export = _export(tmp_path, "demo.prg", _prg(0xC000, bytes(payload)), "--c64", "--entry", "c000")
    report = call_tool("strings", {"export": str(export)})["structuredContent"]
    assert report["encodings"] == ["petscii", "petscii-shifted"]
    assert [(row["unit_address"], row["encoding"], row["form"], row["text"]) for row in report["strings"]] == [
        ("root:0010", "petscii", "zero", "HELLO C64"),
        ("root:0020", "petscii-shifted", "zero", "Hello World"),
    ]
    assert report["strings"][0]["address"] == "c010"
    screen = call_tool("strings", {"export": str(export), "encodings": ["c64-screen"]})["structuredContent"]
    assert ("root:0030", "plain", "HELLO") in _rows(screen)


def test_a_zero_terminated_run_is_not_read_as_pascal(tmp_path):
    image = bytearray(b"\xc3" + b"\xff" * 0x3F)
    text = b" 32 characters follow this space."
    assert text[0] == len(text) - 1
    image[0x10:0x10 + len(text) + 1] = text + b"\x00"
    export = _export(tmp_path, "space.exe", _mz(bytes(image)))
    report = call_tool("strings", {"export": str(export)})["structuredContent"]
    assert _rows(report) == [("root:0010", "zero", text.decode())]


def test_strings_reads_shift_jis(tmp_path):
    image = bytearray(b"\xc3" + b"\xff" * 0x3F)
    text = "ゲームを始める"
    image[0x10:0x10 + 2 * len(text) + 1] = text.encode("cp932") + b"\x00"
    export = _export(tmp_path, "game.exe", _mz(bytes(image)))
    report = call_tool("strings", {"export": str(export), "encodings": ["shift-jis"]})["structuredContent"]
    assert _rows(report) == [("root:0010", "zero", text)]
    assert report["strings"][0]["size"] == 15


def test_ghidra_reports_references_and_immediates(tmp_path, capsys):
    if not os.environ.get("GHIDRA_HOME"):
        pytest.skip("set GHIDRA_HOME to run the Ghidra integration test")
    image = bytearray(0x70)
    # mov ax,seg; mov ds,ax; mov dx,offset hello; mov ah,9; int 21; mov al,[0030] (the Pascal length byte);
    # mov ax,[003a] (inside the C string); mov ah,4c; int 21; ret
    code = bytes.fromhex("b8 00 00 8e d8 ba 48 00 b4 09 cd 21 a0 30 00 a1 3a 00 b4 4c cd 21 c3")
    image[:len(code)] = code
    image[0x30:0x37] = b"\x06Pascal"
    image[0x38:0x43] = b"Si string!\x00"
    image[0x48:0x52] = b"Hello DOS$"
    image[0x54:0x60] = b"Lonely text\x00"
    export = _export(tmp_path, "refs.exe", _mz(bytes(image), (1,)))
    project = tmp_path / "project"
    assert main(["ghidra", "import", str(export), str(project), "--json"]) == 0, capsys.readouterr().err
    capsys.readouterr()
    assert main(["strings", "--export", str(export), "--project", str(project), "--json"]) == 0, \
        capsys.readouterr().err
    report = json.loads(capsys.readouterr().out)
    found = {row["text"]: ([(ref["from"], ref["to"], ref["type"]) for ref in row["references"]],
                           [(site["from"], site["instruction"], site["segment"]) for site in row["immediates"]])
             for row in report["strings"]}
    assert found == {
        "Pascal": ([("root:000c", "root:0030", "READ")], []),
        "Si string!": ([("root:000f", "root:003a", "READ")], []),
        "Hello DOS": ([], [("root:0005", "MOV DX,0x48", "CS")]),
        "Lonely text": ([], []),
    }
    assert (report["referenced"], report["with_immediates"]) == (2, 1)
    assert report["strings"][0]["references"][0]["function"] == "entry"
    assert report["strings"][2]["immediates"][0]["function"] == "entry"
    assert main(["strings", "--export", str(export), "--project", str(project), "--form", "dollar"]) == 0
    assert capsys.readouterr().out.splitlines()[1] == 'root:0048  "Hello DOS"  dollar  0 refs  1 immediates (root:0005)'
    assert main(["immediates", "root:0048", "--project", str(project), "--json"]) == 0
    row, = json.loads(capsys.readouterr().out)["addresses"]
    assert (row["total"], row["instructions"][0]["address"]["unit_address"]) == (1, "root:0005")


def test_ghidra_reports_references_on_a_flat_6502_program(tmp_path, capsys):
    if not os.environ.get("GHIDRA_HOME"):
        pytest.skip("set GHIDRA_HOME to run the Ghidra integration test")
    payload = bytearray(0x30)
    payload[:6] = bytes.fromhex("ad 10 c0 a9 10 60")  # lda $c010; lda #$10; rts
    payload[0x10:0x1a] = b"HELLO C64\x00"
    export = _export(tmp_path, "demo.prg", _prg(0xC000, bytes(payload)), "--c64", "--entry", "c000")
    project = tmp_path / "project"
    assert main(["ghidra", "import", str(export), str(project), "--json"]) == 0, capsys.readouterr().err
    capsys.readouterr()
    report = call_tool("strings", {"export": str(export), "project": str(project)})["structuredContent"]
    row, = report["strings"]
    assert [(ref["from"], ref["to"], ref["type"]) for ref in row["references"]] == [("root:0000", "root:0010", "READ")]
    assert row["immediates"] == [] and (report["referenced"], report["with_immediates"]) == (1, 0)


def test_strings_checks_the_project_before_starting_ghidra(tmp_path):
    export = _dos_export(tmp_path)
    too_many = call_tool("strings", {"export": str(export), "project": str(tmp_path / "p"), "limit": 501})
    assert too_many["isError"] and "at most 500" in too_many["structuredContent"]["error"]["message"]
    missing = call_tool("strings", {"export": str(export), "project": str(tmp_path / "p")})
    assert missing["structuredContent"]["error"]["code"] == "project_not_found"


def test_xrefs_size_is_a_bounded_query_option():
    from retrore.queries import QueryError, normalize_query
    assert normalize_query({"command": "xrefs", "address": "root:0", "size": 16})["size"] == 16
    with pytest.raises(QueryError, match="size must be an integer between 1 and 4096"):
        normalize_query({"command": "xrefs", "address": "root:0", "size": 0})
