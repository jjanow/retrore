import json
from struct import pack, pack_into

import pytest
from unicorn.x86_const import UC_X86_REG_AX, UC_X86_REG_CX, UC_X86_REG_DX

from retrore.cli import main
from retrore.emulator import Emulator, EmulatorError
from retrore.mz import Address, LoadedMZ
from retrore.overlays import Overlay, build_image


def _emulator(code):
    root = LoadedMZ(0x1001, bytes.fromhex(code), Address(0x1001, 0), Address(0x2345, 0x200))
    return Emulator(*build_image(root, "synthetic.exe", []))


def test_cli_calls_non_aligned_entry_and_reads_back_state(tmp_path, capsys):
    # add ax,[bp+2]; add ax,[0100]; mov [0102],ax; ret 2
    code = bytes(19) + bytes.fromhex("89e5 034602 03060001 a30201 c20200")
    header = pack("<2s13H4x", b"MZ", 32 + len(code), 1, 0, 2, 0, 0, 0x400, 0x200, 0, 3, 1, 0, 0)
    program, output = tmp_path / "test.exe", tmp_path / "export"
    program.write_bytes(header + code)
    assert main(["load", str(program), "-o", str(output)]) == 0
    capsys.readouterr()

    assert main([
        "call", "1001:0003", "--export", str(output), "--regs", "ax=7,ds=2222", "--regs", "bx=10",
        "--mem", "1400:0200=0300", "--mem", "2222:0100=0200", "--read", "2222:0102=2",
        "--limit", "5", "--json",
    ]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["address"] == {"segment": 0x1001, "offset": 3, "linear": 0x10013}
    assert report["registers"]["ax"] == 12
    assert report["registers"]["bx"] == 0x10
    assert report["registers"]["sp"] == 0x202
    assert report["memory"] == [
        {"address": {"segment": 0x2222, "offset": 0x102, "linear": 0x22322}, "data": "0c00"}
    ]

    assert main(["call", "root:ffff", "--export", str(output), "--json"]) == 1
    error = json.loads(capsys.readouterr().err)["error"]["message"]
    assert "offset outside unit" in error


def test_recursive_near_call_stops_after_consuming_original_frame():
    # dec cx; jz done; call entry; done: inc ax; ret
    emulator = _emulator("49 7403 e8faff 40 c3")
    countdown = []

    result = emulator.call("ROOT:0", regs={"cx": 3}, limit=14, hooks={
        "root:0": lambda cpu: countdown.append(cpu.reg_read(UC_X86_REG_CX)),
    })
    assert countdown == [3, 2, 1]
    assert result.registers["ax"] == 3
    with pytest.raises(EmulatorError, match="did not return within 13 instructions"):
        emulator.call("root:0", regs={"cx": 3}, limit=13)


def test_calls_relocated_overlay_and_redirects_original_interrupt_stub():
    root = bytearray(80)
    pack_into("<BHHB", root, 0, 0x9A, 0x20, 0x1001, 0xC3)
    pack_into("<HHI4H", root, 16, 0x3FCD, 0, 8, 4, 0, 1, 0)
    pack_into("<HHB", root, 48, 0x3FCD, 0, 0)
    bank = pack("<4sI", b"FBOV", 4) + bytes.fromhex("b83412 cb")
    loaded = LoadedMZ(0x1000, root, Address(0x1000, 0), Address(0x2345, 0x200), (Address(0, 3),))
    image, manifest = build_image(loaded, "synthetic.exe", [Overlay("code.ovr", "code", bank)])
    emulator = Emulator(image, manifest)

    assert emulator.call("root:0").registers["ax"] == 0x1234
    assert emulator.call("tpov_0001:0", far=True).registers["ax"] == 0x1234
    assert emulator.call("1001:0020", far=True).registers["ax"] == 0x1234
    stub = manifest["stubs"][0]
    assert emulator.call("1001:0020", far=True, writes=[
        ("1001:0020", bytes.fromhex(stub["original"])),
        ("tpov_0001:1", bytes.fromhex("7856")),
    ]).registers["ax"] == 0x5678
    assert emulator.call("1001:0020", far=True).registers["ax"] == 0x1234


def test_hooks_supply_interrupt_and_port_io():
    emulator = _emulator("cd10 cd16 cd21 cd1a e560 ef c3")
    interrupts, outputs = [], []

    def interrupt(cpu, number):
        interrupts.append(number)
        cpu.reg_write(UC_X86_REG_DX, 0x3D4)

    def port_in(cpu, port, size):
        assert (port, size) == (0x60, 2)
        assert cpu.reg_read(UC_X86_REG_AX) == 0
        return 0x1234

    result = emulator.call("root:0", interrupts=dict.fromkeys((0x10, 0x16, 0x21, 0x1A), interrupt),
                           on_in=port_in, on_out=lambda cpu, *event: outputs.append(event))
    assert interrupts == [0x10, 0x16, 0x21, 0x1A]
    assert outputs == [(0x3D4, 2, 0x1234)]
    assert result.registers["ax"] == 0x1234


def test_software_interrupt_uses_the_selected_ivt_vector_and_iret_frame():
    emulator = _emulator("cd60 40 c3")
    handler = Address(0x1250, 0x123)
    # Save the handler's FLAGS in DX, then set AX and return with IRET.
    writes = [("0000:0180", pack("<HH", handler.offset, handler.segment)),
              (handler, bytes.fromhex("9c 5a b83412 cf"))]
    with pytest.raises(EmulatorError, match="unhandled interrupt 60h"):
        emulator.call("root:0", writes=writes)
    with pytest.raises(EmulatorError, match="unhandled interrupt 60h"):
        emulator.call("root:0", ivt_interrupts=[0x60])
    result = emulator.call("root:0", writes=writes, regs={"sp": 4, "flags": 0x202}, ivt_interrupts=[0x60])
    assert result.registers["ax"] == 0x1235
    assert result.registers["dx"] & 0x200 == 0
    assert result.registers["flags"] & 0x200
    assert result.registers["sp"] == 4


def test_cli_calls_software_interrupt_through_ivt(tmp_path, capsys):
    code = bytes.fromhex("cd60 c3 b83412 cf")
    header = pack("<2s13H4x", b"MZ", 32 + len(code), 1, 0, 2, 0, 0, 0x20, 0x200, 0, 0, 0, 0, 0)
    exe, export = tmp_path / "test.exe", tmp_path / "export"
    exe.write_bytes(header + code)
    assert main(["load", str(exe), "-o", str(export)]) == 0
    capsys.readouterr()

    assert main(["call", "root:0", "--export", str(export), "--ivt-interrupt", "60",
                 "--mem", "0000:0180=03000010", "--json"]) == 0, capsys.readouterr().err
    assert json.loads(capsys.readouterr().out)["registers"]["ax"] == 0x1234


@pytest.mark.parametrize(("code", "error"), [
    ("cd21c3", "unhandled interrupt 21h at 1001:0000"),
    ("e460c3", "unhandled IN from port 0060h"),
    ("e660c3", "unhandled OUT to port 0060h"),
    ("ebfe", "did not return within 5 instructions"),
    ("f4", "did not return within 5 instructions"),
])
def test_unhandled_io_and_nonreturning_routines_fail(code, error, capsys):
    with pytest.raises(EmulatorError, match=error):
        _emulator(code).call("root:0", limit=5)
    assert not capsys.readouterr().err


def _session_program():
    """Far Pascal routines at segment 1001: init sets ds:[10]=5; add(a, b) stores a+b+[10] in ds:[12] and
    passes it to helper, whose AX it returns; helper returns DEAD."""
    code = bytes.fromhex(
        "c7061000 0500 cb"  # 00 init: mov word [0010],5 / retf
        "55 89e5 8b4606 034608 03061000 a31200 50 9a21000110 5d ca0400"  # 07 add
        "b8adde ca0200"  # 21 helper: mov ax,dead / retf 2
    )
    root = LoadedMZ(0x1001, code, Address(0x1001, 0), Address(0x2345, 0x200))
    return build_image(root, "synthetic.exe", [])


def test_session_keeps_memory_and_stubs_between_calls(tmp_path, capsys):
    from retrore.emulator import Session

    session = Session(Emulator(*_session_program()), data_segment=0x2000)
    session.call("root:0")
    assert session.word("ds:10") == 5
    seen = []
    session.hook("root:21", lambda s: seen.append(s.arg(0)))
    result = session.call("root:7", [3, 4], far=True)
    assert result.registers["ax"] == 0xDEAD and seen == [12] and session.word("ds:12") == 12
    session.stub("root:21", pop=2, ax=0x77)
    assert session.call("root:7", [1, 1]).registers["ax"] == 0x77
    assert session.word("ds:12") == 7 and result.registers["ds"] == 0x2000
    block = session.alloc(5)
    assert block.offset == 0 and block.linear >= 0x10010 and session.read(block, 5) == bytes(5)
    session.set_pointer("ds:20", block)
    assert session.pointer("ds:20") == block
    assert session.alloc(1).linear == block.linear + 16

    image, program = _session_program()
    export = tmp_path / "export"
    export.mkdir()
    (export / "image.bin").write_bytes(image)
    (export / "map.json").write_text(json.dumps(program), encoding="utf-8")
    assert main(["call", "root:7", "--export", str(export), "--far", "--ds", "2000", "--before", "root:0",
                 "--arg", "3,4", "--stub", "root:21=2,42", "--read", "ds:12=2", "--decode", "ds:10", "u16", "2",
                 "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["registers"]["ax"] == 0x42 and report["memory"][0]["data"] == "0c00"
    assert [row["values"]["f0"] for row in report["tables"][0]["rows"]] == [5, 12]
    table = session.decode("ds:20", "target=far")
    assert table["rows"][0]["values"]["target"]["pointer"] == f"{block.segment:04x}:0000"
    assert report["data_segment"] == 0x2000


def test_pascal_data_segment_comes_from_the_system_startup():
    from retrore.emulator import pascal_data_segment

    image = bytearray(0x40)
    image[0:5] = bytes.fromhex("9a 0000 0201")  # call far 0102:0000 (linear 0x1020 - origin 0x1000 = 0x20)
    image[0x20:0x25] = bytes.fromhex("ba 3412 8eda")  # mov dx,1234 / mov ds,dx
    program = {"units": [{"linear": 0x1000, "image_offset": 0}], "entry": {"linear": 0x1000}}
    assert pascal_data_segment(bytes(image), program) == 0x1234
    image[0x23] = 0x90
    assert pascal_data_segment(bytes(image), program) is None
