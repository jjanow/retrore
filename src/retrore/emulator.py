"""Call 16-bit x86 routines from an exported image with Unicorn."""

import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from struct import error as struct_error, pack, unpack
from sys import maxsize

from capstone import CS_ARCH_X86, CS_MODE_16, Cs
from capstone.x86 import X86_INS_RET, X86_INS_RETF
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_INSN, UC_HOOK_INTR, UC_HOOK_MEM_READ, UC_MODE_16
from unicorn import Uc, UcError, x86_const as x86

from .image import PC98_FORMAT, PC98_RAM_END, check_map_version
from .mz import Address

DEFAULT_INSTRUCTION_LIMIT = 1_000_000
_IMAGE_LIMIT = 0x100000
_MEMORY_SIZE = 0x110000  # Includes the high-memory area reachable with A20 enabled.
_WORD_MASK = 0xFFFF
_REGISTERS = {
    name.lower(): getattr(x86, f"UC_X86_REG_{name}")
    for name in ("AX", "BX", "CX", "DX", "SI", "DI", "BP", "SP", "CS", "IP", "DS", "ES", "SS", "FS", "GS", "FLAGS")
}
_SETTABLE = _REGISTERS.keys() - {"cs", "ip"}

AddressInput = str | Address
Interrupt = Callable[[Uc, int], None]
PortIn = Callable[[Uc, int, int], int]
PortOut = Callable[[Uc, int, int, int], None]
CodeHook = Callable[[Uc], None]


class EmulatorError(ValueError):
    """An invalid call request or an emulated routine that did not return."""


@dataclass(frozen=True)
class CallResult:
    address: Address
    registers: dict[str, int]
    memory: tuple[tuple[Address, bytes], ...]


def _word(value: int) -> bool:
    return type(value) is int and 0 <= value <= _WORD_MASK


def _map_address(record: dict) -> Address:
    segment, offset = record["segment"], record["offset"]
    if not _word(segment) or not _word(offset):
        raise ValueError("invalid segment or offset")
    return Address(segment, offset)


def _pc(uc: Uc) -> Address:
    return Address(uc.reg_read(x86.UC_X86_REG_CS), uc.reg_read(x86.UC_X86_REG_IP))


class Emulator:
    """Launch independent real-mode calls with a copy of an exported image."""

    def __init__(self, image: bytes, program_map: dict) -> None:
        self._image = bytes(image)
        self._units: dict[str, tuple[int, int]] = {}
        check_map_version(program_map)
        try:
            image_format = program_map.get("format", "MZ")
            if image_format not in ("MZ", PC98_FORMAT):
                raise ValueError("real-mode routine emulation requires a DOS MZ or PC-98 image")
            units = program_map["units"]
            self._origin = program_map["image_origin"] if image_format == PC98_FORMAT else units[0]["linear"]
            limit = PC98_RAM_END if image_format == PC98_FORMAT else _IMAGE_LIMIT
            if type(self._origin) is not int or not 0 <= self._origin <= self._origin + len(image) <= limit:
                raise ValueError("image extends past the platform image limit")
            for unit in units:
                segment, size, name = unit["segment"], unit["size"], unit["name"].casefold()
                start = unit["image_offset"]
                if not _word(segment) or type(start) is not int or segment * 16 != self._origin + start:
                    raise ValueError(f"invalid placement for unit {name}")
                if type(size) is not int or not 0 <= start <= start + size <= len(image):
                    raise ValueError(f"unit {name} extends outside the image")
                self._units[name] = (segment, size)
            stack = program_map.get("stack") if image_format == PC98_FORMAT else program_map["stack"]
            self._stack = Address(0x9000, 0xFFFE) if stack is None else _map_address(stack)
            self._initial_segments = program_map.get("initial_segments", {})
            if (not isinstance(self._initial_segments, dict)
                    or any(name not in ("ds", "es") or not _word(value)
                           for name, value in self._initial_segments.items())):
                raise ValueError("invalid initial data segments")
            self._stubs = {
                _map_address(stub["address"]).linear: _map_address(stub["target"])
                for stub in program_map.get("stubs", ())
            }
        except (AttributeError, IndexError, KeyError, TypeError, ValueError) as error:
            raise EmulatorError(f"invalid program map: {error}") from error
        self._map = program_map

    @classmethod
    def from_export(cls, export: Path) -> "Emulator":
        try:
            program_map = json.loads((export / "map.json").read_text(encoding="utf-8"))
        except (UnicodeError, json.JSONDecodeError) as error:
            raise EmulatorError(f"invalid map.json: {error}") from error
        return cls((export / "image.bin").read_bytes(), program_map)

    def resolve(self, address: AddressInput) -> Address:
        """Resolve a 16-bit segment:offset or case-insensitive unit:offset."""
        if isinstance(address, Address) and _word(address.segment) and _word(address.offset):
            return address
        match = re.fullmatch(r"([^:]+):([0-9a-fA-F]{1,4})", address) if isinstance(address, str) else None
        if not match:
            raise EmulatorError(f"expected a 16-bit seg:off or unit:offset address, got {address}")
        name, text = match.groups()
        offset = int(text, 16)
        unit = self._units.get(name.casefold())
        if unit is not None:
            segment, size = unit
            if offset >= size:
                raise EmulatorError(f"offset outside unit {name}: {offset:04x}")
            return Address(segment, offset)
        if not re.fullmatch(r"[0-9a-fA-F]{1,4}", name):
            raise EmulatorError(f"unknown unit or invalid segment: {name}")
        return Address(int(name, 16), offset)

    @staticmethod
    def _check_span(address: Address, size: int) -> None:
        if type(size) is not int or not 0 < size <= _MEMORY_SIZE - address.linear:
            raise EmulatorError(f"invalid memory size at {address}: {size}")

    def call(
        self,
        address: AddressInput,
        *,
        regs: Mapping[str, int] | None = None,
        writes: Iterable[tuple[AddressInput, bytes]] = (),
        reads: Iterable[tuple[AddressInput, int]] = (),
        far: bool = False,
        limit: int = DEFAULT_INSTRUCTION_LIMIT,
        interrupts: Mapping[int, Interrupt] | None = None,
        ivt_interrupts: Iterable[int] = (),
        on_in: PortIn | None = None,
        on_out: PortOut | None = None,
        hooks: Mapping[AddressInput, CodeHook] | None = None,
        _capture: CodeHook | None = None,
        _setup: Callable[[Uc], Callable[[], None]] | None = None,
    ) -> CallResult:
        """Run to a 16-bit RET or RETF with optional live hooks and selected IVT vectors."""
        if type(limit) is not int or not 0 < limit < maxsize:
            raise EmulatorError("instruction limit must be a positive supported integer")
        vectors = set()
        for number in ivt_interrupts:
            if type(number) is not int or not 0 <= number <= 0xff:
                raise EmulatorError("interrupt vectors must be unsigned byte values")
            vectors.add(number)
        start = self.resolve(address)
        initial = {"ss": self._stack.segment, "sp": self._stack.offset, "flags": 2, **self._initial_segments}
        for name, value in (regs or {}).items():
            register = name.lower()
            if register not in _SETTABLE:
                raise EmulatorError(f"cannot set register {name} through regs")
            if not _word(value):
                raise EmulatorError(f"{name} must be a 16-bit unsigned value")
            initial[register] = value

        patches = [(self.resolve(where), data) for where, data in writes]
        requests = [(self.resolve(where), size) for where, size in reads]
        for where, data in patches:
            self._check_span(where, len(data))
        for where, size in requests:
            self._check_span(where, size)
        if not (
            any(segment * 16 <= start.linear < segment * 16 + size for segment, size in self._units.values())
            or any(where.linear <= start.linear < where.linear + len(data) for where, data in patches)
        ):
            raise EmulatorError(f"routine address {start} is outside initialized memory")

        uc = Uc(UC_ARCH_X86, UC_MODE_16)
        uc.mem_map(0, _MEMORY_SIZE)
        if self._image:
            uc.mem_write(self._origin, self._image)
        for where, data in patches:
            uc.mem_write(where.linear, data)
        for name, value in initial.items():
            uc.reg_write(_REGISTERS[name], value)
        uc.reg_write(x86.UC_X86_REG_CS, start.segment)
        uc.reg_write(x86.UC_X86_REG_IP, start.offset)
        if _capture is not None:
            _capture(uc)
        io_error = self._install_io(uc, interrupts or {}, vectors, on_in, on_out)
        returned = self._install_return(uc, start, initial, far, hooks or {})
        uc.reg_write(x86.UC_X86_REG_SP, initial["sp"])
        cleanup = _setup(uc) if _setup is not None else None

        try:
            uc.emu_start(start.linear, _MEMORY_SIZE, count=limit)
        except UcError as error:
            raise EmulatorError(f"emulation failed at {_pc(uc)}: {error}") from error
        if (error := io_error()) is not None:
            raise error
        if not returned() or _pc(uc) != start:
            raise EmulatorError(f"routine did not return within {limit} instructions (stopped at {_pc(uc)})")
        if cleanup is not None:
            cleanup()

        registers = {name: uc.reg_read(register) for name, register in _REGISTERS.items()}
        memory = tuple((where, bytes(uc.mem_read(where.linear, size))) for where, size in requests)
        return CallResult(start, registers, memory)

    def _install_return(
        self, uc: Uc, start: Address, initial: dict[str, int], far: bool, hooks: Mapping[AddressInput, CodeHook],
        handles: list | None = None,
    ) -> Callable[[], bool]:
        # Use the entry itself as the return address so a near call needs no spare
        # code byte in its segment. Distinguish a return from recursion or a jump
        # back to the entry by watching for RET to consume this specific frame.
        frame = pack("<HH", start.offset, start.segment) if far else pack("<H", start.offset)
        stack = Address(initial["ss"], (initial["sp"] - len(frame)) & _WORD_MASK)
        initial["sp"] = stack.offset
        uc.mem_write(stack.linear, frame)
        decoder = Cs(CS_ARCH_X86, CS_MODE_16)
        return_opcode = X86_INS_RETF if far else X86_INS_RET
        returning = False
        by_linear = {self.resolve(where).linear: hook for where, hook in hooks.items()}
        entry_hook = by_linear.pop(start.linear, None)

        def read_frame(cpu: Uc, _access: int, _address: int, size: int, _value: int, _data: object) -> None:
            nonlocal returning
            if size != 2 or cpu.reg_read(x86.UC_X86_REG_SP) != stack.offset:
                return
            if cpu.reg_read(x86.UC_X86_REG_SS) != stack.segment or cpu.mem_read(stack.linear, len(frame)) != frame:
                return
            pc = _pc(cpu)
            if not far and pc.segment != start.segment:
                return
            instruction = next(decoder.disasm(cpu.mem_read(pc.linear, 15), pc.linear, count=1), None)
            returning = instruction is not None and instruction.id == return_opcode

        def at_entry(cpu: Uc, _address: int, _size: int, _data: object) -> None:
            if returning and _pc(cpu) == start:
                cpu.emu_stop()
            elif entry_hook is not None:
                entry_hook(cpu)

        def on_code(cpu: Uc, _address: int, _size: int, callback: CodeHook) -> None:
            callback(cpu)

        added = [uc.hook_add(UC_HOOK_MEM_READ, read_frame, begin=stack.linear, end=stack.linear),
                 uc.hook_add(UC_HOOK_CODE, at_entry, begin=start.linear, end=start.linear)]
        for linear, hook in by_linear.items():
            added.append(uc.hook_add(UC_HOOK_CODE, on_code, hook, begin=linear, end=linear))
        if handles is not None:
            handles.extend(added)
        return lambda: returning

    def _install_io(
        self, uc: Uc, interrupts: Mapping[int, Interrupt], vectors: set[int],
        on_in: PortIn | None, on_out: PortOut | None,
    ) -> Callable[[], Exception | None]:
        input_error = None

        def interrupt(cpu: Uc, number: int, _data: object) -> None:
            handler = interrupts.get(number)
            if handler is not None:
                handler(cpu, number)
                return
            pc = _pc(cpu)
            site = Address(pc.segment, (pc.offset - 2) & _WORD_MASK)
            is_int = cpu.mem_read(site.linear, 2) == bytes((0xCD, number))
            target = self._stubs.get(site.linear) if number == 0x3F and is_int else None
            if target is None and is_int and number in vectors:
                offset, segment = unpack("<HH", cpu.mem_read(4 * number, 4))
                if offset or segment:
                    self._enter_interrupt(cpu, pc)
                    target = Address(segment, offset)
            if target is None:
                raise EmulatorError(f"unhandled interrupt {number:02x}h at {site if is_int else pc}")
            cpu.reg_write(x86.UC_X86_REG_CS, target.segment)
            cpu.reg_write(x86.UC_X86_REG_IP, target.offset)

        def port_in(cpu: Uc, port: int, size: int, _data: object) -> int:
            nonlocal input_error
            try:
                if on_in is None:
                    raise EmulatorError(f"unhandled IN from port {port:04x}h at {_pc(cpu)}")
                value = on_in(cpu, port, size)
                if type(value) is not int or not 0 <= value < 1 << (8 * size):
                    raise EmulatorError(f"invalid {size}-byte IN value for port {port:04x}h")
                return value
            except Exception as error:
                # Unicorn's ctypes IN callback must return an integer even after a hook fails.
                input_error = error
                cpu.emu_stop()
                return 0

        def port_out(cpu: Uc, port: int, size: int, value: int, _data: object) -> None:
            if on_out is None:
                raise EmulatorError(f"unhandled OUT to port {port:04x}h at {_pc(cpu)}")
            on_out(cpu, port, size, value)

        uc.hook_add(UC_HOOK_INTR, interrupt)
        uc.hook_add(UC_HOOK_INSN, port_in, None, 1, 0, x86.UC_X86_INS_IN)
        uc.hook_add(UC_HOOK_INSN, port_out, None, 1, 0, x86.UC_X86_INS_OUT)
        return lambda: input_error

    @staticmethod
    def _enter_interrupt(cpu: Uc, continuation: Address) -> None:
        flags = cpu.reg_read(x86.UC_X86_REG_EFLAGS)
        ss = cpu.reg_read(x86.UC_X86_REG_SS)
        sp = cpu.reg_read(x86.UC_X86_REG_SP)
        for word in (flags & _WORD_MASK, continuation.segment, continuation.offset):
            sp = (sp - 2) & _WORD_MASK
            cpu.mem_write(Address(ss, sp).linear, pack("<H", word))
        cpu.reg_write(x86.UC_X86_REG_SP, sp)
        cpu.reg_write(x86.UC_X86_REG_EFLAGS, flags & ~0x300)  # Clear TF and IF.


def pascal_data_segment(image: bytes, program_map: dict) -> int | None:
    """Turbo Pascal's data segment: the entry far-calls System init, which starts with mov dx,DATA / mov ds,dx."""
    try:
        origin = program_map["units"][0]["linear"] - program_map["units"][0]["image_offset"]
        entry = program_map["entry"]["linear"] - origin
        if image[entry] != 0x9A:
            return None
        offset, segment = unpack("<HH", image[entry + 1:entry + 5])
        start = segment * 16 + offset - origin
        if 0 <= start and image[start] == 0xBA and image[start + 3:start + 5] == b"\x8e\xda":
            return unpack("<H", image[start + 1:start + 3])[0]
    except (IndexError, KeyError, TypeError, ValueError, struct_error):
        pass
    return None


SessionHook = Callable[["Session"], None]
_DS_ADDRESS = re.compile(r"\s*ds\s*:\s*([0-9a-fA-F]{1,4})\s*", re.IGNORECASE)


class Session:
    """A real-mode machine over an exported image that keeps its memory, stubs and hooks between calls.

    Use it to run a program's own routines as a test oracle: call an initializer, then the routine under
    test with Pascal or C stack arguments, stub the routines that draw, play sound or wait for input, and
    read the results back. Addresses are unit:offset, seg:off, ds:offset, or an Address.
    """

    def __init__(self, emulator: Emulator, *, data_segment: int | None = None, stack: AddressInput | None = None,
                 heap: AddressInput | None = None, export: Path | None = None) -> None:
        self.emulator = emulator
        self.export = export
        self._evidence = None
        self._resolved: dict[str, Address] = {}
        program_map = emulator._map
        segments = emulator._initial_segments
        if data_segment is None:
            data_segment = segments.get("ds")
        if data_segment is None and (program_map.get("compiler") or {}).get("family") == "Turbo Pascal":
            data_segment = pascal_data_segment(emulator._image, program_map)
        if data_segment is not None and not _word(data_segment):
            raise EmulatorError("data segment must be a 16-bit value")
        self.data_segment = data_segment
        self.stack = emulator._stack if stack is None else emulator.resolve(stack)
        image_end = emulator._origin + len(emulator._image)
        top = max(image_end, self.stack.segment * 16 + self.stack.offset + 2)
        start = self.resolve(heap).linear if heap is not None else (top + 15) & ~15
        if start >= _IMAGE_LIMIT:
            raise EmulatorError("no conventional memory is left for the session heap")
        self._heap_start = self._heap = start
        self.uc = Uc(UC_ARCH_X86, UC_MODE_16)
        self.uc.mem_map(0, _MEMORY_SIZE)
        if emulator._image:
            self.uc.mem_write(emulator._origin, emulator._image)
        self._hooks: dict[int, SessionHook] = {}
        self._handlers: dict[int, Callable[["Session", int], None]] = {}
        interrupts = _SessionInterrupts(self)
        self._io_error = emulator._install_io(self.uc, interrupts, set(), None, None)

    @classmethod
    def from_export(cls, export: Path, **options) -> "Session":
        return cls(Emulator.from_export(export), export=export, **options)

    # Addresses and memory ------------------------------------------------------------------------------------

    def resolve(self, address: AddressInput | int) -> Address:
        if type(address) is int:
            if not 0 <= address < _MEMORY_SIZE:
                raise EmulatorError(f"linear address outside memory: {address:x}")
            return Address(address >> 4, address & 0xF)
        if isinstance(address, str) and (match := _DS_ADDRESS.fullmatch(address)):
            if self.data_segment is None:
                raise EmulatorError("ds: addresses need a data segment; pass data_segment")
            return Address(self.data_segment, int(match[1], 16))
        if not isinstance(address, str):
            return self.emulator.resolve(address)
        if (known := self._resolved.get(address)) is not None:
            return known
        text = address
        if "@" in text:
            # SOURCE@OFFSET: a file offset in an input file, such as GAME.OVR@2a42b.
            from .evidence import EvidenceError, ExportEvidence, expand_file_address
            if self.export is None:
                raise EmulatorError("file offsets need a session made with Session.from_export")
            try:
                if self._evidence is None:
                    self._evidence = ExportEvidence(self.export)
                text = expand_file_address(self.export, text, image=self._evidence)
            except EvidenceError as error:
                raise EmulatorError(str(error)) from error
        resolved = self._resolved[address] = self.emulator.resolve(text)
        return resolved

    def ds(self, offset: int) -> Address:
        return self.resolve(f"ds:{offset & _WORD_MASK:x}")

    def read(self, address: AddressInput | int, size: int) -> bytes:
        where = self.resolve(address)
        Emulator._check_span(where, size)
        return bytes(self.uc.mem_read(where.linear, size))

    def write(self, address: AddressInput | int, data: bytes) -> None:
        where = self.resolve(address)
        Emulator._check_span(where, len(data))
        self.uc.mem_write(where.linear, bytes(data))

    def byte(self, address: AddressInput | int) -> int:
        return self.read(address, 1)[0]

    def word(self, address: AddressInput | int) -> int:
        return unpack("<H", self.read(address, 2))[0]

    def set_byte(self, address: AddressInput | int, value: int) -> None:
        self.write(address, bytes((value & 0xFF,)))

    def set_word(self, address: AddressInput | int, value: int) -> None:
        self.write(address, pack("<H", value & _WORD_MASK))

    def pointer(self, address: AddressInput | int) -> Address:
        """A far pointer stored as offset then segment."""
        offset, segment = unpack("<HH", self.read(address, 4))
        return Address(segment, offset)

    def set_pointer(self, address: AddressInput | int, target: AddressInput) -> None:
        target = self.resolve(target)
        self.write(address, pack("<HH", target.offset, target.segment))

    def place(self, linear: int) -> dict:
        """Describe a linear address with its unit address when an exported unit covers it."""
        from .image import image_units
        from .search import locate
        if not hasattr(self, "_units"):
            self._units = image_units(self.emulator._map, len(self.emulator._image))
        return locate(self.emulator._map, self._units, linear)

    def decode(self, address: AddressInput | int, fields: str, *, count: int = 1, stride: int | None = None) -> dict:
        """Decode typed records from live memory, with the field syntax of `retrore decode`."""
        from .decode import check_table, decode_records, parse_fields, table_report
        layout = parse_fields(fields)
        stride = check_table(layout, count, stride)
        start = self.resolve(address)
        Emulator._check_span(start, stride * (count - 1) + sum(width for _, _, width in layout))
        rows = decode_records(lambda linear, size: bytes(self.uc.mem_read(linear, size)), start.linear, layout,
                              count, stride, ds=self.data_segment, place=self.place)
        return table_report(self.place(start.linear), layout, count, stride, self.data_segment, rows)

    def alloc(self, size: int) -> Address:
        """Zeroed, paragraph-aligned memory from the session heap."""
        if type(size) is not int or size < 0:
            raise EmulatorError("allocation size must be a nonnegative integer")
        start = (self._heap + 15) & ~15
        if start + size > _IMAGE_LIMIT:
            raise EmulatorError("session heap is full")
        self._heap = start + size
        self.uc.mem_write(start, bytes(size))
        return Address(start >> 4, 0)

    def reset_heap(self) -> None:
        self._heap = self._heap_start

    # Registers and the stack ---------------------------------------------------------------------------------

    def reg(self, name: str) -> int:
        try:
            return self.uc.reg_read(_REGISTERS[name.lower()])
        except KeyError:
            raise EmulatorError(f"unknown register {name}") from None

    def set_reg(self, name: str, value: int) -> None:
        if name.lower() not in _REGISTERS or not _word(value):
            raise EmulatorError(f"cannot set {name} to {value!r}")
        self.uc.reg_write(_REGISTERS[name.lower()], value)

    def arg(self, offset: int, *, far: bool = True) -> int:
        """The stack word `offset` bytes above the return address, at the entry of a hooked routine."""
        frame = 4 if far else 2
        return self.word(Address(self.reg("ss"), (self.reg("sp") + frame + offset) & _WORD_MASK))

    def return_from(self, *, pop: int = 0, far: bool = True, ax: int | None = None, dx: int | None = None) -> None:
        """Return from the routine whose entry is executing, as RETF pop (or RET pop) would."""
        ss, sp = self.reg("ss"), self.reg("sp")
        offset = self.word(Address(ss, sp))
        segment = self.word(Address(ss, (sp + 2) & _WORD_MASK)) if far else self.reg("cs")
        if ax is not None:
            self.set_reg("ax", ax & _WORD_MASK)
        if dx is not None:
            self.set_reg("dx", dx & _WORD_MASK)
        self.set_reg("sp", (sp + (4 if far else 2) + pop) & _WORD_MASK)
        self.uc.reg_write(x86.UC_X86_REG_CS, segment)
        self.uc.reg_write(x86.UC_X86_REG_IP, offset)

    # Hooks, stubs and interrupts -----------------------------------------------------------------------------

    def hook(self, address: AddressInput | int, callback: SessionHook) -> None:
        """Run callback(session) before the instruction at address; a later hook there replaces it."""
        linear = self.resolve(address).linear
        if linear not in self._hooks:
            self.uc.hook_add(UC_HOOK_CODE, self._on_hook, begin=linear, end=linear)
        self._hooks[linear] = callback

    def stub(self, address: AddressInput | int, *, pop: int = 0, far: bool = True,
             ax: int | Callable[["Session"], int] | None = None, dx: int | None = None) -> None:
        """Skip the routine at address: return at once, removing pop argument bytes and setting AX and DX."""
        if type(pop) is not int or not 0 <= pop <= _WORD_MASK:
            raise EmulatorError("pop must be a byte count")

        def skip(session: "Session") -> None:
            session.return_from(pop=pop, far=far, ax=ax(session) if callable(ax) else ax, dx=dx)

        self.hook(address, skip)

    def interrupt(self, number: int, handler: Callable[["Session", int], None]) -> None:
        """Handle INT number with handler(session, number); unhandled interrupts stop the call."""
        if type(number) is not int or not 0 <= number <= 0xFF:
            raise EmulatorError("interrupt numbers are byte values")
        self._handlers[number] = handler

    def _on_hook(self, uc: Uc, address: int, _size: int, _data: object) -> None:
        callback = self._hooks.get(address)
        if callback is not None:
            callback(self)

    # Calls ---------------------------------------------------------------------------------------------------

    def call(self, address: AddressInput, args: Iterable[int] = (), *, far: bool = True,
             regs: Mapping[str, int] | None = None, limit: int = DEFAULT_INSTRUCTION_LIMIT,
             fill: int | None = 0xEE) -> CallResult:
        """Call a routine and run until it returns; memory changes stay for the next call.

        args are words pushed in order (Pascal pushes the first parameter first; a far pointer is its
        segment, then its offset). DS and ES start as the data segment. fill paints the stack area below
        the arguments so that an uninitialized local reads the same on every run (None leaves it).
        """
        if type(limit) is not int or not 0 < limit < maxsize:
            raise EmulatorError("instruction limit must be a positive supported integer")
        start = self.resolve(address)
        uc = self.uc
        stack = self.stack
        sp = stack.offset
        if fill is not None:
            low = max(0, sp - 0x800)
            uc.mem_write(stack.segment * 16 + low, bytes((fill,)) * (sp - low))
        for value in args:
            if type(value) is not int:
                raise EmulatorError("stack arguments must be integers")
            sp = (sp - 2) & _WORD_MASK
            uc.mem_write(Address(stack.segment, sp).linear, pack("<H", value & _WORD_MASK))
        initial = {"ss": stack.segment, "sp": sp, "flags": 2}
        if self.data_segment is not None:
            initial |= {"ds": self.data_segment, "es": self.data_segment}
        for name, value in (regs or {}).items():
            register = name.lower()
            if register not in _SETTABLE or not _word(value):
                raise EmulatorError(f"cannot set register {name} to {value!r}")
            initial[register] = value
        for name, value in initial.items():
            if name != "sp":
                uc.reg_write(_REGISTERS[name], value)
        handles: list = []
        returned = self.emulator._install_return(uc, start, initial, far, {}, handles)
        uc.reg_write(x86.UC_X86_REG_SP, initial["sp"])
        uc.reg_write(x86.UC_X86_REG_CS, start.segment)
        uc.reg_write(x86.UC_X86_REG_IP, start.offset)
        try:
            uc.emu_start(start.linear, _MEMORY_SIZE, count=limit)
        except UcError as error:
            raise EmulatorError(f"emulation failed at {_pc(uc)}: {error}") from error
        finally:
            for handle in handles:
                uc.hook_del(handle)
        if (error := self._io_error()) is not None:
            raise error
        if not returned() or _pc(uc) != start:
            raise EmulatorError(f"routine did not return within {limit} instructions (stopped at {_pc(uc)})")
        registers = {name: uc.reg_read(register) for name, register in _REGISTERS.items()}
        return CallResult(start, registers, ())


class _SessionInterrupts(dict):
    """The interrupt table Emulator._install_io reads, answering from a session's handlers."""

    def __init__(self, session: Session) -> None:
        super().__init__()
        self.session = session

    def get(self, number, default=None):
        handler = self.session._handlers.get(number)
        if handler is None:
            return default
        return lambda _cpu, vector: handler(self.session, vector)
