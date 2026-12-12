"""Read a compare chain (a compiled `case` or `switch` without a jump table) as a value-to-target table.

Compilers such as Turbo Pascal emit `cmp al,imm / jne next` runs, value groups as `cmp / je body` runs,
ranges as `cmp lo / jb next / cmp hi / jbe body`, and some compilers subtract as they go
(`dec al / je`, `sub al,n / je`). This module follows the path taken when no case matches and tracks the
set of selector values that can still be on each path, so the result is exact for those shapes: every
value of the selector's width reaches exactly one target.
"""

from collections import deque
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_16, Cs, CsInsn
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from .image import ImageUnit, image_units, read_map
from .search import SearchError, _expand, locate, resolve_address, segmented

MAX_NODES = 4096
_SCAN = 48  # instructions searched for the first compare when the address is a routine entry
_CHAIN_HOPS = 3  # unconditional jumps followed to find where a chain continues

# Branch conditions on (left - right) as Python predicates over unsigned and signed values.
_CONDITIONS = {
    "je": lambda u, s, k, ks: u == k, "jz": lambda u, s, k, ks: u == k,
    "jne": lambda u, s, k, ks: u != k, "jnz": lambda u, s, k, ks: u != k,
    "jb": lambda u, s, k, ks: u < k, "jc": lambda u, s, k, ks: u < k, "jnae": lambda u, s, k, ks: u < k,
    "jae": lambda u, s, k, ks: u >= k, "jnc": lambda u, s, k, ks: u >= k, "jnb": lambda u, s, k, ks: u >= k,
    "jbe": lambda u, s, k, ks: u <= k, "jna": lambda u, s, k, ks: u <= k,
    "ja": lambda u, s, k, ks: u > k, "jnbe": lambda u, s, k, ks: u > k,
    "jl": lambda u, s, k, ks: s < ks, "jnge": lambda u, s, k, ks: s < ks,
    "jge": lambda u, s, k, ks: s >= ks, "jnl": lambda u, s, k, ks: s >= ks,
    "jle": lambda u, s, k, ks: s <= ks, "jng": lambda u, s, k, ks: s <= ks,
    "jg": lambda u, s, k, ks: s > ks, "jnle": lambda u, s, k, ks: s > ks,
}
# After `or r,r`, `test r,r` or `dec r` only the zero and sign flags describe the value.
_ZERO_ONLY = {"je", "jz", "jne", "jnz"}


class CaseChainError(SearchError):
    """An address that does not start a readable compare chain."""


class _Values:
    """A set of selector values kept as sorted, disjoint, inclusive ranges."""

    def __init__(self, ranges):
        self.ranges = tuple(ranges)

    @classmethod
    def everything(cls, width: int) -> "_Values":
        return cls(((0, (1 << width) - 1),))

    def __bool__(self) -> bool:
        return bool(self.ranges)

    def size(self) -> int:
        return sum(high - low + 1 for low, high in self.ranges)

    def split(self, predicate, cuts) -> tuple["_Values", "_Values"]:
        """Values for which predicate holds, and the rest. The predicate is constant between the cut points."""
        taken, rest = [], []
        for low, high in self.ranges:
            points = [low, *sorted(cut for cut in cuts if low < cut <= high), high + 1]
            for start, stop in zip(points, points[1:]):
                (taken if predicate(start) else rest).append((start, stop - 1))
        return _Values(_merge(taken)), _Values(_merge(rest))


def _merge(ranges):
    merged = []
    for low, high in sorted(ranges):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return merged


class _Code:
    """Decode 16-bit x86 instructions of the export at segment:offset coordinates."""

    def __init__(self, image: bytes, program: dict, units: list[ImageUnit]):
        self.image, self.program, self.units = image, program, units
        self.decoder = Cs(CS_ARCH_X86, CS_MODE_16)
        self.decoder.detail = True
        self.cache: dict[tuple[int, int], CsInsn | None] = {}

    def at(self, segment: int, offset: int) -> CsInsn | None:
        key = segment, offset
        if key not in self.cache:
            linear = segment * 16 + offset
            unit = next((unit for unit in self.units if unit.linear <= linear < unit.linear + unit.file_size), None)
            instruction = None
            if unit is not None:
                start = unit.image_offset + linear - unit.linear
                end = unit.image_offset + unit.file_size
                instruction = next(self.decoder.disasm(self.image[start:min(start + 15, end)], offset, count=1), None)
            self.cache[key] = instruction
        return self.cache[key]


def _operand_text(instruction: CsInsn, index: int) -> str:
    return instruction.op_str.split(",")[index].strip()


def _width(instruction: CsInsn) -> int:
    return instruction.operands[0].size * 8


def _selector(instruction: CsInsn) -> tuple[str, int] | None:
    """The operand an instruction compares or adjusts, with its width, if it can take part in a chain."""
    operands = instruction.operands
    name = instruction.mnemonic
    if name == "cmp" and len(operands) == 2 and operands[1].type == X86_OP_IMM and \
            operands[0].type in (X86_OP_REG, X86_OP_MEM):
        return _operand_text(instruction, 0), _width(instruction)
    if name in ("or", "test", "and") and len(operands) == 2 and operands[0].type == X86_OP_REG \
            and operands[1].type == X86_OP_REG and operands[0].reg == operands[1].reg:
        return _operand_text(instruction, 0), _width(instruction)
    if name in ("dec", "inc") and len(operands) == 1 and operands[0].type == X86_OP_REG:
        return _operand_text(instruction, 0), _width(instruction)
    if name in ("sub", "add") and len(operands) == 2 and operands[0].type == X86_OP_REG \
            and operands[1].type == X86_OP_IMM:
        return _operand_text(instruction, 0), _width(instruction)
    return None


def _jump_target(instruction: CsInsn) -> int | None:
    operand = instruction.operands[0] if instruction.operands else None
    return operand.imm & 0xFFFF if operand is not None and operand.type == X86_OP_IMM else None


class _Reader:
    def __init__(self, code: _Code, segment: int, selector: str, width: int):
        self.code, self.segment, self.selector, self.width = code, segment, selector, width
        self.mask = (1 << width) - 1

    def chain_at(self, offset: int) -> int | None:
        """Follow a few unconditional jumps; return the offset if a chain instruction on the selector is there."""
        for _ in range(_CHAIN_HOPS + 1):
            instruction = self.code.at(self.segment, offset)
            if instruction is None:
                return None
            if instruction.mnemonic == "jmp" and (target := _jump_target(instruction)) is not None:
                offset = target
                continue
            found = _selector(instruction)
            return offset if found == (self.selector, self.width) else None
        return None

    def resolve(self, offset: int) -> int:
        """Where a body that starts with unconditional jumps really begins."""
        for _ in range(_CHAIN_HOPS):
            instruction = self.code.at(self.segment, offset)
            if instruction is None or instruction.mnemonic != "jmp" or (target := _jump_target(instruction)) is None:
                break
            offset = target
        return offset

    def read(self, start: int) -> tuple[dict[int, _Values], list[int]]:
        targets: dict[int, _Values] = {}
        sites = []
        # Each work item: offset of a chain instruction, the selector values that can reach it, and the bias
        # (current selector = original selector - bias) from earlier dec and sub instructions. Paths can meet
        # again in a tree of compares; each arrives with its own values, so nothing is merged early.
        queue = deque([(start, _Values.everything(self.width), 0)])
        nodes = 0

        def reach(offset: int, values: _Values, bias: int, flags) -> None:
            if not values:
                return
            follow = self.code.at(self.segment, offset)
            if flags is not None and follow is not None and follow.mnemonic in _CONDITIONS:
                branch(offset, follow, values, bias, flags)
                return
            chain = self.chain_at(offset)
            if chain is not None:
                queue.append((chain, values, bias))
                return
            # Not a chain instruction: these values reach a case body (or the default).
            offset = self.resolve(offset)
            previous = targets.get(offset)
            targets[offset] = values if previous is None else _Values(_merge(previous.ranges + values.ranges))

        def branch(offset: int, instruction: CsInsn, values: _Values, bias: int, flags) -> None:
            kind, constant, flag_bias = flags
            name = instruction.mnemonic
            if kind == "zero" and name not in _ZERO_ONLY:
                raise CaseChainError(f"{name} after a zero test at {offset:04x} is not supported")
            signed_constant = constant - (1 << self.width) if constant >> (self.width - 1) else constant

            def predicate(original: int) -> bool:
                value = (original - flag_bias) & self.mask
                signed = value - (1 << self.width) if value >> (self.width - 1) else value
                return _CONDITIONS[name](value, signed, constant, signed_constant)

            # The outcome can only change where the compared value crosses the constant, the sign bit or zero.
            cuts = {(point + flag_bias) & self.mask for point in (constant, constant + 1, 1 << (self.width - 1), 0)}
            taken, fall = values.split(predicate, cuts)
            sites.append(offset)
            reach(_jump_target(instruction), taken, bias, None)
            reach(offset + instruction.size, fall, bias, flags)

        while queue:
            nodes += 1
            if nodes > MAX_NODES:
                raise CaseChainError("compare chain is too long to read")
            offset, values, bias = queue.popleft()
            instruction = self.code.at(self.segment, offset)
            name = instruction.mnemonic
            sites.append(offset)
            if name == "cmp":
                flags = ("compare", instruction.operands[1].imm & self.mask, bias)
            elif name in ("or", "test", "and"):
                # r OR r, r AND r and TEST r,r clear CF and OF and set ZF and SF from r: a compare with 0.
                flags = ("compare", 0, bias)
            elif name == "sub":
                # sub sets the flags of comparing the value before the subtraction with the amount.
                amount = instruction.operands[1].imm & self.mask
                flags = ("compare", amount, bias)
                bias = (bias + amount) & self.mask
            else:
                # dec, inc and add leave only the zero test of the new value usable.
                amount = 1 if name in ("dec", "inc") else instruction.operands[1].imm & self.mask
                bias = (bias + (amount if name == "dec" else -amount)) & self.mask
                flags = ("zero", 0, bias)
            reach(offset + instruction.size, values, bias, flags)
        return targets, sites


def _ranges(values: _Values) -> list[list[int]]:
    return [[low, high] for low, high in values.ranges]


def read_case_chain(export: Path, address: str, *, limit: int | None = None) -> dict:
    """Read the compare chain at (or within the first instructions after) an address as a case table."""
    address = _expand(export, address)
    image = (export / "image.bin").read_bytes()
    program = read_map(export)
    if not segmented(program):
        raise CaseChainError("compare chains are read for 16-bit x86 (DOS and PC-98) exports only")
    units = image_units(program, len(image))
    resolved = resolve_address(program, units, address)
    segment, offset = resolved["segment"], resolved["offset"]
    code = _Code(image, program, units)

    def where(value: int) -> dict:
        return locate(program, units, segment * 16 + value)

    selector = None
    load = None
    previous = None
    scan = offset
    for _ in range(_SCAN):
        instruction = code.at(segment, scan)
        if instruction is None:
            break
        found = _selector(instruction)
        if found is not None and instruction.mnemonic in ("cmp", "or", "test", "and"):
            selector = found
            if previous is not None and previous.mnemonic in ("mov", "movzx") and \
                    _operand_text(previous, 0) == found[0]:
                load = {**where(previous.address), "instruction": f"{previous.mnemonic} {previous.op_str}"}
            break
        if instruction.mnemonic in ("ret", "retf", "iret", "jmp") or instruction.mnemonic in _CONDITIONS:
            break
        previous = instruction
        scan += instruction.size
    if selector is None:
        raise CaseChainError(f"no compare of a register or memory operand with a constant at {address}")

    reader = _Reader(code, segment, *selector)
    targets, sites = reader.read(scan)
    width = selector[1]
    rows = []
    for target, values in targets.items():
        row = {"target": where(target), "values": _ranges(values), "count": values.size()}
        body = code.at(segment, target)
        calls = []
        cursor = target
        for _ in range(3):
            if body is None:
                break
            if body.mnemonic in ("call", "lcall"):
                calls.append(body)
                break
            if body.mnemonic in ("jmp", "ret", "retf") or body.mnemonic in _CONDITIONS:
                break
            cursor += body.size
            body = code.at(segment, cursor)
        if calls:
            call = calls[0]
            operand = call.operands[0]
            if call.mnemonic == "lcall" and len(call.operands) == 2 and \
                    all(item.type == X86_OP_IMM for item in call.operands):
                far_segment, far_offset = (item.imm & 0xFFFF for item in call.operands)
                row["first_call"] = locate(program, units, far_segment * 16 + far_offset)
            elif call.mnemonic == "call" and operand.type == X86_OP_IMM:
                row["first_call"] = where(operand.imm & 0xFFFF)
            else:
                row["first_call"] = {"instruction": f"{call.mnemonic} {call.op_str}"}
        rows.append(row)
    rows.sort(key=lambda row: row["values"][0][0])
    # The default is the target that takes the most values, when one clearly does.
    counts = sorted((row["count"] for row in rows), reverse=True)
    default = None
    if counts and (len(counts) == 1 or counts[0] > counts[1]):
        default = max(rows, key=lambda row: row["count"])
        default["default"] = True
    cases = [row for row in rows if row is not default]
    explicit = sum(row["count"] for row in cases)
    page = cases if limit is None else cases[:limit]
    return {
        "address": where(offset), "chain_start": where(scan),
        "selector": {"operand": selector[0], "width": width, "load": load},
        "case_count": len(cases), "value_count": explicit,
        "default": None if default is None else {key: default[key] for key in default if key != "default"},
        "cases": page,
        "compare_sites": [where(site)["unit_address"] or where(site)["address"] for site in sorted(set(sites))],
    } | ({"truncated": True} if len(page) < len(cases) else {})
