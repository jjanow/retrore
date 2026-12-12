import json
import os
from struct import pack_into

import pytest

from retrore.cli import main


def _record(segment, offset):
    return {"segment": segment, "offset": offset, "linear": segment * 16 + offset}


def _stub_and_switch_export(path):
    """A root whose only way into the overlay is a jump-table case that calls a far-jump overlay stub."""
    root = bytearray(0x100)
    root[0x00:0x04] = bytes.fromhex("e8 0d 00 c3")        # entry: call 0010; ret
    root[0x10:0x1C] = bytes.fromhex(
        "83 fb 01"                                       # cmp bx, 1
        " 77 0b"                                         # ja 0020 (default)
        " d1 e3"                                         # shl bx, 1
        " 2e ff a7 30 00"                                # jmp cs:[bx+0030]
    )
    root[0x20] = 0xC3                                    # default: ret
    root[0x21:0x27] = bytes.fromhex("9a 40 00 00 10 c3")  # case 0: call far 1000:0040 (the stub); ret
    root[0x27:0x2B] = bytes.fromhex("b8 02 00 c3")        # case 1: mov ax, 2; ret
    root[0x30:0x34] = bytes.fromhex("21 00 27 00")        # the jump table
    root[0x40:0x45] = bytes.fromhex("ea 00 00 10 10")     # stub: jmp far 1010:0000
    overlay = bytearray(0x20)
    overlay[0x00:0x04] = bytes.fromhex("e8 05 00 cb")     # overlay entry: call 0008; retf
    overlay[0x08:0x0C] = bytes.fromhex("b8 01 00 c3")     # the goal: mov ax, 1; ret
    program = {
        "format": "MZ", "program": "PATH.EXE", "entry": _record(0x1000, 0),
        "stack": _record(0x1000, 0xF0), "relocation_count": 0, "relocations": [],
        "stubs": [{"unit": "root", "address": _record(0x1000, 0x40), "target": _record(0x1010, 0),
                   "original": "cd3f000000"}],
        "calls": [],
        "jump_tables": [{
            "unit": "root", "kind": "jump", "bound": "compare", "address": _record(0x1000, 0x17),
            "guard": _record(0x1000, 0x10), "table": _record(0x1000, 0x30), "default": _record(0x1000, 0x20),
            "targets": [_record(0x1000, 0x21), _record(0x1000, 0x27)],
        }],
        "units": [
            {"name": "root", "segment": 0x1000, "linear": 0x10000, "image_offset": 0, "size": 0x100},
            {"name": "ovl", "segment": 0x1010, "linear": 0x10100, "image_offset": 0x100, "size": 0x20,
             "entries": [0]},
        ],
    }
    path.mkdir()
    (path / "map.json").write_text(json.dumps(program), encoding="utf-8")
    (path / "image.bin").write_bytes(bytes(root + overlay))
    return path


def test_callpath_crosses_a_jump_table_and_an_overlay_stub(tmp_path, capsys):
    if not os.environ.get("GHIDRA_HOME"):
        pytest.skip("set GHIDRA_HOME to run the Ghidra integration test")
    export, project = _stub_and_switch_export(tmp_path / "export"), tmp_path / "callpath"
    assert main(["ghidra", "import", str(export), str(project), "--json"]) == 0, capsys.readouterr().err
    capsys.readouterr()
    try:
        assert main(["callpath", "root:0", "ovl:8", "--compact", "--project", str(project), "--json"]) == 0, \
            capsys.readouterr().err
        report = json.loads(capsys.readouterr().out)
        assert report["shortest"] == 4 and report["truncated"] == {"depth": False, "nodes": False, "paths": False}
        path, = report["paths"]
        assert (path["length"], path["candidate"]) == (4, False)
        chain = [(step["from"]["entry"], step["to"]["entry"], [(site["address"], site["kind"])
                                                               for site in step["sites"]])
                 for step in path["steps"]]
        assert chain == [
            ("root:0000", "root:0010", [("root:0000", "call")]),
            # The call sits in a case reached only through the jump table.
            ("root:0010", "root:0040", [("root:0021", "call")]),
            # The stub's far jump into the overlay.
            ("root:0040", "ovl:0000", [("root:0040", "jump")]),
            ("ovl:0000", "ovl:0008", [("ovl:0000", "call")]),
        ]
        # Ghidra makes the stub a thunk, which takes the name of the overlay routine it jumps to.
        assert path["steps"][2]["sites"][0]["reference"] == "UNCONDITIONAL_JUMP"

        # The overlay never returns to the root by a call, and a short depth finds nothing.
        assert main(["callpath", "ovl:8", "root:0", "--project", str(project), "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["paths"] == []
        assert main(["callpath", "root:0", "ovl:8", "--max-depth", "3", "--project", str(project), "--json"]) == 0
        shallow = json.loads(capsys.readouterr().out)
        assert (shallow["shortest"], shallow["paths"], shallow["truncated"]["depth"]) == (None, [], True)

        assert main(["callpath", "root:0", "ovl:8", "--project", str(project)]) == 0
        text = capsys.readouterr().out.splitlines()
        assert text[0].endswith(": 1 paths, shortest 4 steps")
        assert "[root:0021 call] ovl_0000 -> [root:0040 jump] ovl_0000" in text[1]
    finally:
        main(["worker", "stop", "--project", str(project)])
        capsys.readouterr()


def _mz(image, relocations):
    header = bytearray(48)
    file_size = len(header) + len(image)
    pack_into("<2s13H", header, 0, b"MZ", file_size % 512, (file_size + 511) // 512, len(relocations), 3, 0, 0,
              0x40, 0x3E, 0, 0, 0, 0x1C, 0)
    for index, offset in enumerate(relocations):
        pack_into("<2H", header, 0x1C + 4 * index, offset, 0)
    return bytes(header) + bytes(image)


def test_callpath_marks_steps_through_candidate_targets(tmp_path, capsys):
    if not os.environ.get("GHIDRA_HOME"):
        pytest.skip("set GHIDRA_HOME to run the Ghidra integration test")
    image = bytearray(0x410)
    image[:6] = bytes.fromhex("36 ff 1e 00 00 c3")  # call far ss:[0]; ret
    image[0x30:0x35] = bytes.fromhex("55 8b ec 5d cb")
    pack_into("<HH", image, 0x400, 0x30, 0)  # The stack segment holds a far pointer to the routine
    exe = tmp_path / "sample.exe"
    exe.write_bytes(_mz(image, [0x402]))
    export, project = tmp_path / "export", tmp_path / "candidates"
    assert main(["load", str(exe), "-o", str(export), "--base-segment", "2000"]) == 0
    capsys.readouterr()
    assert main(["ghidra", "import", str(export), str(project), "--json"]) == 0, capsys.readouterr().err
    capsys.readouterr()
    try:
        assert main(["callpath", "root:0", "root:30", "--compact", "--project", str(project), "--json"]) == 0
        path, = json.loads(capsys.readouterr().out)["paths"]
        step, = path["steps"]
        site, = step["sites"]
        assert (path["candidate"], step["candidate"], site["address"], site["reference"]) == (
            True, True, "root:0000", "CANDIDATE")
        assert site["evidence"]
        assert main(["callpath", "root:0", "root:30", "--proved-only", "--project", str(project), "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["paths"] == []
        assert main(["callpath", "root:0", "root:30", "--project", str(project)]) == 0
        assert "[root:0000 call (candidate)]" in capsys.readouterr().out
    finally:
        main(["worker", "stop", "--project", str(project)])
        capsys.readouterr()
