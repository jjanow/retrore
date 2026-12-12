import json

import pytest

from retrore.case_chains import CaseChainError, read_case_chain
from retrore.cli import main
from retrore.mcp import call_tool

_SHORT = {"je": 0x74, "jne": 0x75, "jb": 0x72, "jbe": 0x76, "ja": 0x77, "jl": 0x7C, "jg": 0x7F, "jmp": 0xEB}


def _assemble(*items):
    """Bytes for raw byte strings, ("label", name), and short jumps (mnemonic, label)."""
    labels, position = {}, 0
    for item in items:
        if isinstance(item, bytes):
            position += len(item)
        elif item[0] == "label":
            labels[item[1]] = position
        else:
            position += 2
    code = bytearray()
    for item in items:
        if isinstance(item, bytes):
            code += item
        elif item[0] != "label":
            code += bytes((_SHORT[item[0]], (labels[item[1]] - len(code) - 2) & 0xFF))
    return bytes(code), labels


def _export(tmp_path, code, *, image_format="MZ"):
    program = {"format": image_format, "program": "CASE.EXE", "entry": {"segment": 0, "offset": 0, "linear": 0},
               "stack": {"segment": 0, "offset": 0x400, "linear": 0x400}, "relocation_count": 0,
               "relocations": [], "stubs": [], "calls": [],
               "units": [{"name": "root", "segment": 0, "linear": 0, "image_offset": 0, "size": len(code)}]}
    if image_format != "MZ":
        program = {"format": image_format, "program": "case", "units": [
            {"name": "code", "linear": 0, "image_offset": 0, "size": len(code), "file_size": len(code)}]}
    (tmp_path / "map.json").write_text(json.dumps(program), encoding="utf-8")
    (tmp_path / "image.bin").write_bytes(code)
    return tmp_path


def _table(report):
    rows = {row["target"]["unit_address"]: row["values"] for row in report["cases"]}
    return rows, report["default"]["target"]["unit_address"] if report["default"] else None


def test_values_groups_ranges_and_default(tmp_path):
    code, labels = _assemble(
        bytes.fromhex("55 8b ec a0 00 01"),  # push bp / mov bp,sp / mov al,[0100]
        bytes.fromhex("3c 00"), ("jne", "c1"), bytes.fromhex("e8 00 01"), ("jmp", "end"),  # case 0: call
        ("label", "c1"), bytes.fromhex("3c 02"), ("je", "two"),
        bytes.fromhex("3c 03"), ("je", "two"),
        bytes.fromhex("3c 0a"), ("jb", "end"),
        bytes.fromhex("3c 14"), ("jbe", "range"),
        ("jmp", "end"),
        ("label", "two"), b"\x90", ("label", "range"), b"\x90", ("label", "end"), b"\xc3")
    report = read_case_chain(_export(tmp_path, code), "root:0")
    assert report["selector"]["operand"] == "al" and report["selector"]["width"] == 8
    assert report["selector"]["load"]["instruction"] == "mov al, byte ptr [0x100]"
    assert report["chain_start"]["unit_address"] == "root:0006"
    rows, default = _table(report)
    assert rows == {"root:000a": [[0, 0]], f"root:{labels['two']:04x}": [[2, 3]],
                    f"root:{labels['range']:04x}": [[10, 20]]}
    assert default == f"root:{labels['end']:04x}"
    assert report["default"]["values"] == [[1, 1], [4, 9], [21, 255]]
    assert report["case_count"] == 3 and report["value_count"] == 14
    case_zero = next(row for row in report["cases"] if row["values"] == [[0, 0]])
    assert case_zero["first_call"]["linear"] == 0x10D


def test_decrement_and_subtract_chain_on_a_word(tmp_path):
    code, labels = _assemble(
        bytes.fromhex("0b c0"), ("je", "zero"),  # or ax,ax
        b"\x48", ("je", "one"),  # dec ax
        bytes.fromhex("83 e8 03"), ("jb", "two_three"),  # sub ax,3: below means the value was 2 or 3
        ("je", "four"),
        ("label", "other"), b"\xc3", ("label", "zero"), b"\x90", ("label", "one"), b"\x90",
        ("label", "two_three"), b"\x90", ("label", "four"), b"\xc3")
    report = read_case_chain(_export(tmp_path, code), "0:0")
    rows, default = _table(report)
    assert report["selector"]["width"] == 16
    assert rows == {f"root:{labels['zero']:04x}": [[0, 0]], f"root:{labels['one']:04x}": [[1, 1]],
                    f"root:{labels['two_three']:04x}": [[2, 3]], f"root:{labels['four']:04x}": [[4, 4]]}
    assert default == f"root:{labels['other']:04x}"


def test_signed_compare_and_jump_hops(tmp_path):
    code, labels = _assemble(
        bytes.fromhex("3c fe"), ("jl", "negative"),  # al < -2 (signed)
        bytes.fromhex("3c 05"), ("jne", "hop"), ("jmp", "five"),
        ("label", "hop"), ("jmp", "next"),
        ("label", "next"), bytes.fromhex("3c 06"), ("je", "six"),
        ("label", "rest"), b"\xc3", ("label", "negative"), b"\x90", ("label", "five"), b"\x90",
        ("label", "six"), b"\xc3")
    rows, default = _table(read_case_chain(_export(tmp_path, code), "root:0"))
    assert rows == {f"root:{labels['negative']:04x}": [[0x80, 0xFD]], f"root:{labels['five']:04x}": [[5, 5]],
                    f"root:{labels['six']:04x}": [[6, 6]]}
    assert default == f"root:{labels['rest']:04x}"


def test_errors_cli_and_mcp(tmp_path, capsys):
    export = _export(tmp_path, bytes.fromhex("3c 01 74 01 c3 c3"))
    with pytest.raises(CaseChainError, match="no compare"):
        read_case_chain(export, "root:4")
    assert main(["case-chain", "root:0", "--export", str(export)]) == 0
    out = capsys.readouterr().out
    assert "1 cases" in out and "root:0005" in out
    result = call_tool("case_chain", {"export": str(export), "address": "root:0"})
    assert not result["isError"] and result["structuredContent"]["cases"][0]["values"] == [[1, 1]]
    flat = tmp_path / "flat"
    flat.mkdir()
    with pytest.raises(CaseChainError, match="16-bit x86"):
        read_case_chain(_export(flat, b"\x00", image_format="C64_PRG"), "0")


def test_pool_of_radiance_dispatcher_session_and_tables(tmp_path, capsys):
    import os
    from pathlib import Path

    from retrore.decode import DecodeError, decode_table
    from retrore.emulator import Session

    directory = os.environ.get("RETRORE_POR_DIR")
    if not directory:
        pytest.skip("set RETRORE_POR_DIR to run the real-game test")
    files = {path.name.upper(): path for path in Path(directory).iterdir()}
    export = tmp_path / "export"
    assert main(["load", str(files["START.EXE"]), "--overlay", str(files["GAME.OVR"]), "-o", str(export)]) == 0
    capsys.readouterr()
    # The script-opcode dispatcher: a compare chain on one byte, opcodes 00-3d without 1f.
    report = read_case_chain(export, "GAME.OVR@3c73")
    assert report["selector"]["operand"] == "al" and report["case_count"] == 49
    assert report["default"]["values"] == [[0x1F, 0x1F], [0x3E, 0xFF]]
    # The spell-routine table is filled at run time: decode refuses it until the builder has run.
    with pytest.raises(DecodeError, match="uninitialized"):
        decode_table(export, "ds:6b84", "far")
    session = Session.from_export(export)
    assert session.data_segment is not None
    session.call("GAME.OVR@2a42b")
    pointers = [session.pointer(f"ds:{0x6B84 + 4 * index:x}") for index in range(68)]
    assert all(pointer.segment for pointer in pointers) and len(set(pointers)) > 30


def test_zero_test_takes_signed_jumps_and_far_first_calls(tmp_path):
    code, labels = _assemble(
        bytes.fromhex("0a c0"), ("jg", "positive"),  # or al,al / jg: al > 0 signed
        ("je", "zero"),
        ("label", "negative"), bytes.fromhex("9a 3412 0000"), b"\xc3",  # call far 0000:1234
        ("label", "positive"), b"\xc3",
        ("label", "zero"), b"\xc3")
    report = read_case_chain(_export(tmp_path, code), "root:0")
    rows, default = _table(report)
    assert rows == {f"root:{labels['positive']:04x}": [[1, 0x7F]], f"root:{labels['zero']:04x}": [[0, 0]]}
    assert default == f"root:{labels['negative']:04x}" and report["default"]["values"] == [[0x80, 0xFF]]
    assert report["default"]["first_call"]["linear"] == 0x1234
