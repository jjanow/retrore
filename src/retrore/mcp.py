"""A Model Context Protocol server over stdio for retrore queries.

JSON-RPC 2.0 messages arrive one per line on stdin and leave one per line on stdout. The server is
dual-era: legacy clients open with `initialize` (protocol 2025-11-25 and earlier), and current clients
(2026-07-28) send `io.modelcontextprotocol/*` metadata in each request's `_meta`.

Tools come from the query registry. A tool call builds the same request the CLI builds and runs it
through the same functions, so validation, results, and error objects match `--json` output.
"""

import argparse
import contextlib
import copy
import json
import signal
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import IO

from . import doctor, worker
from .annotations import COMMENT_TYPES, MAX_EDITS, annotate
from .cli import (
    HANDLED_ERRORS, _assignment, _export_image, _hex_segment, _number, _overlay_segments, _runtime_loads, _stub,
    build_program, call_report, error_report, member_options, program_options,
)
from .emulator import DEFAULT_INSTRUCTION_LIMIT
from .containers import inspect_members
from .errors import CONTRACT_VERSION
from .case_chains import read_case_chain
from .decode import FIELD_HELP, MAX_ROWS as MAX_DECODE_ROWS, decode_table
from .compare import DEFAULT_LIMIT as COMPARE_LIMIT, MAX_LIMIT as COMPARE_MAX_LIMIT, compare_projects
from .evidence import ADDRESS_SPACES, FILE_OFFSET_KINDS, MAX_BYTES, inspect_bytes, map_address
from .ghidra import QUERY_TIMEOUT, GhidraError, cancellable, check_cancelled, check_timeout, query, query_batch
from .queries import query_definitions
from .schema import DIALECT, query_schema
from .search import (
    ENCODINGS, POINTER_KINDS, WIDTHS, find_bytes, find_pointers, find_relocations, find_text, lookup_symbols,
    search_pattern,
)
from .strings import DEFAULT_MIN_LENGTH, FORMS as STRING_FORMS, MAX_REFERENCE_STRINGS, strings_report

MODERN_VERSIONS = ("2026-07-28",)
LEGACY_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
SUPPORTED_VERSIONS = MODERN_VERSIONS + LEGACY_VERSIONS

_META_VERSION = "io.modelcontextprotocol/protocolVersion"
_META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
_META_SERVER = "io.modelcontextprotocol/serverInfo"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
UNSUPPORTED_VERSION = -32022

# Tool calls run on worker threads. Calls on one Ghidra project wait for each other because Ghidra locks
# the project; other calls run concurrently up to this many at a time.
MAX_CONCURRENT_CALLS = 4

# Tool definitions do not change while the server runs.
_CACHE_TTL_MS = 3_600_000

INSTRUCTIONS = (
    "retrore answers questions about retro executables analyzed in a headless Ghidra project. Pass the "
    "project path (the .gpr file or its path without the suffix) to each query tool, and prefer the batch "
    "tool for independent queries. The server keeps each project open in Ghidra between calls, so the first "
    "call on a project takes a few seconds and later calls are fast; calls on one project run one at a time. "
    "Results and error objects match the CLI's --json output under query contract "
    f"{CONTRACT_VERSION}; branch on error.code. Inspect and export programs with the info and load tools, "
    "then create the project with the CLI: `retrore ghidra import EXPORT PROJECT`."
)

_PROJECT = {"type": "string", "minLength": 1,
            "description": "path to the Ghidra project (.gpr file, or its path without the suffix)"}
_PROJECT_PROGRAM = {"type": "string", "minLength": 1,
                    "description": "exact program name at the project root (default image.bin)"}


def _timeout_schema(default: str) -> dict:
    return {"type": "number", "minimum": 0,
            "description": f"stop headless Ghidra after this many seconds (default: {default}; 0 disables the limit)"}


def _flatten(schema: dict) -> dict:
    """Move top-level composition keywords into the description.

    Some tool-calling APIs reject `oneOf`, `anyOf`, and `allOf` at the top level of a tool's input
    schema. Those constraints stay enforced by retrore's validation, and `retrore schema` keeps them.
    """
    return {key: value for key, value in schema.items() if key not in ("oneOf", "anyOf", "allOf")}


class UnknownTool(LookupError):
    """No tool has the requested name."""


class InvalidArguments(GhidraError):
    """Tool arguments outside the query request, such as project or timeout, are invalid."""


def server_version() -> str:
    try:
        return version("retrore")
    except PackageNotFoundError:
        return "0+unknown"


def _query_tool(command: str, definition: dict, document: dict) -> dict:
    request = document["$defs"][f"{command}_request"]
    schema = copy.deepcopy(request)
    schema.pop("title", None)
    del schema["properties"]["command"]
    schema["required"].remove("command")
    schema["properties"] = {"project": _PROJECT, "program": _PROJECT_PROGRAM, **schema["properties"],
                            "timeout": _timeout_schema(f"{QUERY_TIMEOUT} seconds")}
    schema["required"].insert(0, "project")
    schema = {"$schema": DIALECT, **_flatten(schema)}
    description = request["description"]
    for group in definition.get("one_of", []):
        description += f". Requires exactly one of {', '.join(group)}"
    for group in definition.get("any_of", []):
        description += f". Requires at least one nonempty {' or '.join(group)}"
    for name, required in definition.get("dependent_required", {}).items():
        description += f". {name} requires {' and '.join(required)}"
    return {"name": command, "title": f"retrore {command}", "description": description + ".",
            "inputSchema": schema}


def _batch_tool(document: dict) -> dict:
    return {
        "name": "batch",
        "title": "retrore batch",
        "description": "Run an ordered array of query requests in one read-only Ghidra session. Each request has "
                       "a command and that command's parameters, as for the individual tools. Rows carry either "
                       "result or a coded error.",
        "inputSchema": {
            "$schema": DIALECT,
            "type": "object",
            "properties": {
                "project": _PROJECT,
                "program": _PROJECT_PROGRAM,
                "requests": {"$ref": "#/$defs/batch"},
                "timeout": _timeout_schema("the larger of 600 seconds and 60 seconds per query"),
            },
            "required": ["project", "requests"],
            "additionalProperties": False,
            "$defs": document["$defs"],
        },
    }


def _where_is_tool() -> dict:
    return {
        "name": "where_is",
        "title": "retrore where-is",
        "description": "Find a byte pattern across the file-backed units of an export from `retrore load`. Give "
                       "exactly one of bytes, string, constant, or pointer. Matches can overlap. Strings are tried "
                       "in every text encoding of the export's platform (PETSCII and screen codes on the C64, "
                       "high-bit ASCII on the Apple II, ATASCII and screen codes on Atari 8-bit, Shift-JIS on "
                       "Japanese machines). A pointer search finds stored DOS near and far pointers, 68k longs, "
                       "or 6502 and Z80 words holding an address, and marks relocation-backed hits. Each match "
                       "carries its input file coordinate in `file` (null when not file-backed). Request "
                       "absolute-short for 68k short addresses or split for 6502 split table candidates.",
        "inputSchema": {
            "$schema": DIALECT,
            "type": "object",
            "properties": {
                "export": {"type": "string", "minLength": 1, "description": "directory from retrore load"},
                "bytes": {"type": "string", "description": "hexadecimal bytes, spaces allowed"},
                "string": {"type": "string", "description": "literal string in the image's supported encoding"},
                "constant": {"type": ["integer", "string"],
                             "description": "integer, or decimal or 0x-prefixed string, in the image's byte order"},
                "width": {"enum": list(WIDTHS), "description": "constant width in bytes (default 2)"},
                "pointer": {"type": "string", "minLength": 1,
                            "description": "find stored pointers to this unit:offset, seg:off, hex address, or "
                                           "SOURCE@OFFSET input file offset"},
                "pointer_kinds": {"type": "array", "minItems": 1, "items": {"enum": list(POINTER_KINDS)},
                                  "description": "only these pointer kinds. DOS: far, near. Flat: absolute. "
                                                 "68k: absolute-short. 6502: split."},
                "encoding": {"enum": list(ENCODINGS),
                             "description": "string encoding (default: every encoding of the export's platform)"},
                "ignore_case": {"type": "boolean", "description": "match strings in either letter case"},
                "file_offsets": {"type": "boolean", "description": "add each match's input file coordinate"},
            },
            "required": ["export"],
            "additionalProperties": False,
        },
    }


def _compare_tool() -> dict:
    project = {"type": "string", "minLength": 1, "description": "Ghidra project (.gpr file or its path without suffix)"}
    program = {"type": "string", "minLength": 1, "description": "program name in the project (default image.bin)"}
    return {
        "name": "compare",
        "title": "retrore compare",
        "description": "Pair the routines of two analyzed Ghidra programs, such as two releases or two games built "
                       "from the same code, as `retrore compare --json` does. Pairs come from symbols, equal "
                       "normalized bodies, bodies equal up to constants, call graph and data context, aligned "
                       "callee lists of paired routines, and routine order between pairs in the same unit. Each "
                       "match names its signal in matched_by and its status (same_body or changed_candidate); "
                       "unpaired routines list their candidates. Pages share limit and offset.",
        "inputSchema": {
            "$schema": DIALECT,
            "type": "object",
            "properties": {
                "before": project, "after": project, "before_program": program, "after_program": program,
                "limit": {"type": "integer", "minimum": 1, "maximum": COMPARE_MAX_LIMIT,
                          "description": f"rows per list (default {COMPARE_LIMIT})"},
                "offset": {"type": "integer", "minimum": 0, "description": "skip this many rows per list"},
                "storage": {"type": "boolean", "description": "include memory block matches"},
                "instructions": {"type": "boolean", "description": "include instruction maps for same bodies"},
                "semantics": {"type": "boolean",
                              "description": "decompile routines to suggest cross-language candidates (slow)"},
                "timeout": _timeout_schema(f"{int(QUERY_TIMEOUT)} seconds per project"),
            },
            "required": ["before", "after"],
            "additionalProperties": False,
        },
    }


def _call_compare(arguments: dict) -> dict:
    unknown = arguments.keys() - _compare_tool()["inputSchema"]["properties"].keys()
    if unknown:
        raise InvalidArguments(f"unsupported options for compare: {', '.join(sorted(unknown))}")
    paths = []
    for side in ("before", "after"):
        value = arguments.get(side)
        if not isinstance(value, str) or not value:
            raise InvalidArguments(f"{side} must be a nonempty path string")
        paths.append(Path(value))
    options = {name: _optional(arguments, name, bool) or False for name in ("storage", "instructions", "semantics")}
    limit, offset = _optional(arguments, "limit", int), _optional(arguments, "offset", int)
    names = {f"{side}_program": _optional(arguments, f"{side}_program", str) or "image.bin"
             for side in ("before", "after")}
    with contextlib.ExitStack() as stack:
        # Take the project locks in a fixed order so two compares in opposite directions cannot deadlock.
        # One lock per project, even when both sides name it differently.
        keys = {str(path.resolve()).removesuffix(".gpr"): path for path in paths}
        for key in sorted(keys):
            stack.enter_context(_project_session(keys[key]))
        return compare_projects(*paths, **names, **options,
                                limit=COMPARE_LIMIT if limit is None else limit, offset=offset or 0,
                                timeout=_timeout(arguments, QUERY_TIMEOUT))


_EXPORT = {"type": "string", "minLength": 1, "description": "directory from retrore load"}
_ADDRESS_TEXT = {"type": "string", "minLength": 1,
                 "description": "unit:offset, seg:off, hexadecimal address, or SOURCE@OFFSET (hex offset in an "
                                "input file, such as GAME.OVR@3cab)"}


def _case_chain_tool() -> dict:
    return {
        "name": "case_chain",
        "title": "retrore case-chain",
        "description": "Read a compare chain, a case or switch compiled to compares and conditional jumps instead "
                       "of a jump table, from an export of a 16-bit x86 program, as `retrore case-chain --json` "
                       "does. Give the first compare or a routine entry shortly before it. Returns the selector "
                       "operand and the instruction that loaded it, each case's values as inclusive ranges with "
                       "its target and first call, and the default target with the values left over. Handles "
                       "cmp/jcc runs, ranges, signed compares, dec and sub chains, and jump hops.",
        "inputSchema": {
            "$schema": DIALECT,
            "type": "object",
            "properties": {
                "export": _EXPORT, "address": _ADDRESS_TEXT,
                "limit": {"type": "integer", "minimum": 1, "description": "maximum cases"},
            },
            "required": ["export", "address"],
            "additionalProperties": False,
        },
    }


def _annotate_tool() -> dict:
    edit = {
        "type": "object",
        "properties": {
            "address": {"type": "string", "minLength": 1,
                        "description": "hexadecimal unit:offset, seg:off, or flat address"},
            "kind": {"enum": ["function", "label", "comment"],
                     "description": "function renames the function starting at address; label adds a global "
                                    "label for code or data, not at a function entry; comment adds a comment"},
            "value": {"type": "string", "minLength": 1, "description": "the name, or the comment text"},
            "comment_type": {"enum": list(COMMENT_TYPES), "description": "comment placement (default pre)"},
        },
        "required": ["address", "kind", "value"],
        "additionalProperties": False,
    }
    return {
        "name": "annotate",
        "title": "retrore annotate",
        "description": "Record what you worked out in the Ghidra project, as `retrore annotate --json` does: "
                       "rename functions, label code or data, and add plate, pre, end-of-line, or post comments, "
                       "so later decomp, callers, and context output use the names. Previews by default; set "
                       "apply to save. Apply saves nothing if any edit conflicts: an existing manual name or a "
                       "different existing comment (unless replace is set), or no function at a function edit's "
                       "address. Edits already present report as unchanged.",
        "inputSchema": {
            "$schema": DIALECT,
            "type": "object",
            "properties": {
                "project": _PROJECT, "program": _PROJECT_PROGRAM,
                "edits": {"type": "array", "minItems": 1, "maxItems": MAX_EDITS, "items": edit},
                "apply": {"type": "boolean", "description": "save the edits if none conflicts (default false)"},
                "replace": {"type": "boolean",
                            "description": "replace a different manual function name or comment instead of "
                                           "reporting a conflict (default false)"},
                "timeout": _timeout_schema(f"{QUERY_TIMEOUT:g} seconds"),
            },
            "required": ["project", "edits"],
            "additionalProperties": False,
        },
    }


def _call_annotate(arguments: dict) -> dict:
    unknown = arguments.keys() - {"project", "program", "edits", "apply", "replace", "timeout"}
    if unknown:
        raise InvalidArguments(f"unsupported options for annotate: {', '.join(sorted(unknown))}")
    project, timeout = _project(arguments), _timeout(arguments, QUERY_TIMEOUT)
    apply, replace = arguments.get("apply", False), arguments.get("replace", False)
    if type(apply) is not bool or type(replace) is not bool:
        raise InvalidArguments("apply and replace must be booleans")
    program = _optional(arguments, "program", str) or "image.bin"
    with _project_session(project):
        return annotate(project, arguments.get("edits"), apply=apply, replace=replace, program=program,
                        timeout=timeout)


def _doctor_tool() -> dict:
    return {
        "name": "doctor",
        "title": "retrore doctor",
        "description": "Check this retrore installation, as `retrore doctor --json` does: Python dependencies, "
                       "GHIDRA_HOME and Java, the deployed commit, MCP servers and workers running older code "
                       "than the installed version, and optionally the latest GitHub release. Each check has a "
                       "status (ok, warn, error, skipped), a detail, and a fix when it is not ok.",
        "inputSchema": {
            "$schema": DIALECT,
            "type": "object",
            "properties": {
                "offline": {"type": "boolean",
                            "description": "skip the latest-release request to GitHub (default true)"},
                "repo": {"type": "string", "minLength": 1,
                         "description": "retrore checkout to compare the deployment with (default: the server's "
                                        "working directory)"},
            },
            "additionalProperties": False,
        },
    }


def _call_doctor(arguments: dict) -> dict:
    unknown = arguments.keys() - {"offline", "repo"}
    if unknown:
        raise InvalidArguments(f"unsupported options for doctor: {', '.join(sorted(unknown))}")
    offline = arguments.get("offline", True)
    if type(offline) is not bool:
        raise InvalidArguments("offline must be a boolean")
    repo = _optional(arguments, "repo", str)
    return doctor.diagnose(offline=offline, repo=Path(repo) if repo else None)


def _call_case_chain(arguments: dict) -> dict:
    export = _export_arguments("case_chain", arguments, {"address", "limit"})
    address = _optional(arguments, "address", str)
    if address is None:
        raise InvalidArguments("address is required")
    return read_case_chain(export, address, limit=_optional(arguments, "limit", int))


_STRINGS = {"type": "array", "items": {"type": "string", "minLength": 1}}


def _call_tool() -> dict:
    return {
        "name": "call",
        "title": "retrore call",
        "description": "Run a routine of an export under emulation and return its registers and selected memory, "
                       "as `retrore call --json` does. On 16-bit x86 exports one call can also push stack "
                       "arguments, stub routines that draw or wait for input (return at once with RETF n and an "
                       "AX value), run initializers first, and address the data segment as ds:OFFSET (Turbo "
                       "Pascal's is found from its startup) or input files as SOURCE@OFFSET. For many cases, "
                       "use the Python Session API, which keeps memory and hooks between calls.",
        "inputSchema": {
            "$schema": DIALECT,
            "type": "object",
            "properties": {
                "export": _EXPORT,
                "address": {"type": "string", "minLength": 1,
                            "description": "unit:offset, seg:off, ds:offset, SOURCE@OFFSET, or hex address"},
                "far": {"type": "boolean", "description": "the routine returns with RETF (default: near RET)"},
                "args": {"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": 0xFFFF},
                         "description": "stack words pushed in order (Pascal: first parameter first)"},
                "regs": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0,
                                                                    "maximum": 0xFFFF},
                         "description": "initial registers"},
                "mem": {**_STRINGS, "description": "ADDR=HEXBYTES writes before the call"},
                "read": {**_STRINGS, "description": "ADDR=SIZE reads after the return"},
                "stubs": {**_STRINGS, "description": "far routines to skip: ADDR[=POP[,AX]], POP decimal, AX hex"},
                "near_stubs": {**_STRINGS, "description": "near routines to skip, same form"},
                "before": {**_STRINGS, "description": "far routines to call first without arguments"},
                "data_segment": {"type": "string", "pattern": "^[0-9a-fA-F]{1,4}$",
                                 "description": "data segment override (hex)"},
                "decode": {"type": "array", "items": {
                    "type": "object", "required": ["address", "fields"], "additionalProperties": False,
                    "properties": {"address": {"type": "string", "minLength": 1},
                                   "fields": {"type": "string", "minLength": 1, "description": FIELD_HELP},
                                   "count": {"type": "integer", "minimum": 1},
                                   "stride": {"type": "integer", "minimum": 1}}},
                           "description": "tables to decode from memory after the return, as the decode tool"},
                "ivt_interrupts": {"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": 255},
                                   "description": "INT vectors dispatched through the interrupt vector table"},
                "limit": {"type": "integer", "minimum": 1, "description": "maximum instructions"},
            },
            "required": ["export", "address"],
            "additionalProperties": False,
        },
    }


def _call_routine(arguments: dict) -> dict:
    properties = _call_tool()["inputSchema"]["properties"]
    export = _export_arguments("call", arguments, set(properties) - {"export"})
    address = _optional(arguments, "address", str)
    if address is None:
        raise InvalidArguments("address is required")

    def strings(name: str) -> list[str]:
        value = arguments.get(name, [])
        if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
            raise InvalidArguments(f"{name} must be an array of nonempty strings")
        return value

    def words(name: str, maximum: int) -> list[int]:
        value = arguments.get(name, [])
        if not isinstance(value, list) or any(type(item) is not int or not 0 <= item <= maximum for item in value):
            raise InvalidArguments(f"{name} must be an array of integers from 0 to {maximum}")
        return value

    regs = arguments.get("regs", {})
    if not isinstance(regs, dict) or any(type(value) is not int for value in regs.values()):
        raise InvalidArguments("regs must map register names to integers")
    try:
        writes = [(where, bytes.fromhex(data)) for where, data in
                  (_assignment(text, "ADDR=HEXBYTES") for text in strings("mem"))]
        reads = [(where, _number(size, 10)) for where, size in
                 (_assignment(text, "ADDR=SIZE") for text in strings("read"))]
        stubs = [_stub(text) for text in strings("stubs")]
        near_stubs = [_stub(text) for text in strings("near_stubs")]
        segment = _optional(arguments, "data_segment", str)
        data_segment = int(segment, 16) if segment is not None else None
    except ValueError as error:
        raise InvalidArguments(str(error)) from error
    tables = arguments.get("decode", [])
    if not isinstance(tables, list) or any(
            not isinstance(row, dict) or row.keys() - {"address", "fields", "count", "stride"}
            or not isinstance(row.get("address"), str) or not isinstance(row.get("fields"), str)
            or any(key in row and type(row[key]) is not int for key in ("count", "stride")) for row in tables):
        raise InvalidArguments("decode must be an array of {address, fields, count, stride} objects")
    limit = _optional(arguments, "limit", int)
    report = call_report(export, address, far=bool(_optional(arguments, "far", bool)), regs=regs, writes=writes,
                         reads=reads, limit=DEFAULT_INSTRUCTION_LIMIT if limit is None else limit,
                         ivt_interrupts=tuple(words("ivt_interrupts", 0xFF)), args=tuple(words("args", 0xFFFF)),
                         stubs=stubs, near_stubs=near_stubs, before=tuple(strings("before")),
                         data_segment=data_segment,
                         tables=[(row["address"], row["fields"], row.get("count", 1), row.get("stride"))
                                 for row in tables])
    report.pop("architecture")  # As `retrore call --json` prints it.
    return report


def _decode_tool() -> dict:
    return {
        "name": "decode",
        "title": "retrore decode",
        "description": "Decode typed records or tables from the initialized bytes of an export, as `retrore "
                       "decode --json` does: integer fields, far and near pointers resolved to unit addresses, "
                       "Pascal and C strings, and raw bytes. Address data-segment tables as ds:OFFSET (the data "
                       "segment comes from the map, or Turbo Pascal's startup). Tables that the program fills at "
                       "run time are refused; run the code with the call tool instead.",
        "inputSchema": {
            "$schema": DIALECT,
            "type": "object",
            "properties": {
                "export": _EXPORT,
                "address": {"type": "string", "minLength": 1,
                            "description": "unit:offset, seg:off, ds:OFFSET, SOURCE@OFFSET, or hex address"},
                "fields": {"type": "string", "minLength": 1, "description": FIELD_HELP},
                "count": {"type": "integer", "minimum": 1, "maximum": MAX_DECODE_ROWS,
                          "description": "records (default 1)"},
                "stride": {"type": "integer", "minimum": 1, "description": "bytes between records"},
                "data_segment": {"type": "string", "pattern": "^[0-9a-fA-F]{1,4}$",
                                 "description": "data segment override (hex)"},
            },
            "required": ["export", "address", "fields"],
            "additionalProperties": False,
        },
    }


def _call_decode(arguments: dict) -> dict:
    export = _export_arguments("decode", arguments, {"address", "fields", "count", "stride", "data_segment"})
    address, fields = _optional(arguments, "address", str), _optional(arguments, "fields", str)
    if address is None or fields is None:
        raise InvalidArguments("address and fields are required")
    segment = _optional(arguments, "data_segment", str)
    count = _optional(arguments, "count", int)
    return decode_table(export, address, fields, count=1 if count is None else count,
                        stride=_optional(arguments, "stride", int),
                        ds=None if segment is None else int(segment, 16))


def _relocations_tool() -> dict:
    return {
        "name": "relocations",
        "title": "retrore relocs",
        "description": "List loader relocations in an export from `retrore load`, as `retrore relocs --json` "
                       "does. DOS relocations patch segment words; 68k relocations patch longs. Filter by unit, "
                       "site range (at and size), or target (DOS: same segment; 68k: value in [target, +size)).",
        "inputSchema": {
            "$schema": DIALECT,
            "type": "object",
            "properties": {
                "export": _EXPORT, "unit": {"type": "string", "minLength": 1, "description": "unit name"},
                "at": _ADDRESS_TEXT, "target": _ADDRESS_TEXT,
                "size": {"type": "integer", "minimum": 1, "description": "range size in bytes for at and target"},
                "limit": {"type": "integer", "minimum": 1, "description": "maximum relocations"},
                "offset": {"type": "integer", "minimum": 0, "description": "skip this many after filtering"},
            },
            "required": ["export"],
            "additionalProperties": False,
        },
    }


def _lookup_tool() -> dict:
    return {
        "name": "lookup",
        "title": "retrore lookup",
        "description": "Look up names from an export's map.json without Ghidra, as `retrore lookup --json` does: "
                       "unit symbols, entry points, overlay entries and stubs, runtime signatures, hardware "
                       "labels, and memory regions. Give a name (exact, or * and ? pattern) or an address to get "
                       "the nearest symbol at or below it.",
        "inputSchema": {
            "$schema": DIALECT,
            "type": "object",
            "properties": {
                "export": _EXPORT,
                "name": {"type": "string", "minLength": 1, "description": "exact name or * and ? pattern"},
                "address": _ADDRESS_TEXT,
                "ignore_case": {"type": "boolean", "description": "match names ignoring case"},
                "limit": {"type": "integer", "minimum": 1, "description": "maximum symbols for a name search"},
            },
            "required": ["export"],
            "additionalProperties": False,
        },
    }


def _strings_tool() -> dict:
    return {
        "name": "strings",
        "title": "retrore strings",
        "description": "List the text strings in the file-backed units of an export from `retrore load`, as "
                       "`retrore strings --json` does: Pascal (length byte first), DOS `$`-terminated, "
                       "zero-terminated, and plain runs in the platform's encodings (screen codes on request). Each "
                       "byte belongs to one string, preferring Pascal, then dollar, zero, and plain. With project, "
                       "each listed string carries the incoming Ghidra references to any of its bytes and the "
                       "instructions whose immediate operand holds its address "
                       f"(default page 100 strings, at most {MAX_REFERENCE_STRINGS}).",
        "inputSchema": {
            "$schema": DIALECT,
            "type": "object",
            "properties": {
                "export": _EXPORT,
                "unit": {"type": "string", "minLength": 1, "description": "only strings in this unit"},
                "encodings": {"type": "array", "minItems": 1, "items": {"enum": list(ENCODINGS)},
                              "description": "text encodings (default: the platform's, without screen codes)"},
                "min_length": {"type": "integer", "minimum": 1, "maximum": 255, "default": DEFAULT_MIN_LENGTH,
                               "description": "minimum characters, not counting tab, CR, and LF"},
                "forms": {"type": "array", "minItems": 1, "items": {"enum": list(STRING_FORMS)},
                          "description": "only strings stored these ways (default: all)"},
                "limit": {"type": "integer", "minimum": 1, "description": "maximum strings"},
                "offset": {"type": "integer", "minimum": 0, "description": "skip this many after filtering"},
                "file_offsets": {"type": "boolean", "description": "add each string's input file coordinate"},
                "project": {**_PROJECT, "description": "Ghidra project: add references to each listed string"},
                "program": _PROJECT_PROGRAM,
                "timeout": _timeout_schema("the larger of 600 seconds and 60 seconds per string"),
            },
            "required": ["export"],
            "additionalProperties": False,
        },
    }


def _call_strings(arguments: dict) -> dict:
    export = _export_arguments("strings", arguments, {
        "unit", "encodings", "min_length", "forms", "limit", "offset", "file_offsets", "project", "program",
        "timeout"})
    options = dict(
        unit=_optional(arguments, "unit", str), encodings=arguments.get("encodings"),
        min_length=arguments.get("min_length", DEFAULT_MIN_LENGTH), forms=arguments.get("forms"),
        limit=_optional(arguments, "limit", int), offset=_optional(arguments, "offset", int) or 0,
        file_offsets=bool(_optional(arguments, "file_offsets", bool)))
    if "project" not in arguments:
        if "program" in arguments or "timeout" in arguments:
            raise InvalidArguments("program and timeout require project")
        return strings_report(export, **options)
    project = _project(arguments)
    with _project_session(project):
        return strings_report(export, **options, project=project, program=_optional(arguments, "program", str),
                              timeout=_timeout(arguments, None))


_EXPORT_EVIDENCE = {
    "bytes": ("Read initialized bytes before and after loader edits", {
        "size": {"type": "integer", "minimum": 1, "maximum": MAX_BYTES, "default": 32},
        "source_file": {"type": "string", "minLength": 1, "description": "Original unpacked DOS file"},
    }),
    "address_map": ("Map a location across the address spaces of an export. For an input file offset use "
                    "space=file with source (or member), or give address as SOURCE@OFFSET", {
        "space": {"type": "string", "enum": list(ADDRESS_SPACES), "default": "logical"},
        "source": {"type": "string", "minLength": 1},
        "member": {"type": "string", "minLength": 1},
        "offset_kind": {"type": "string", "enum": list(FILE_OFFSET_KINDS)},
        "state": {"type": "string", "minLength": 1},
        "all_states": {"type": "boolean"},
        "source_file": {"type": "string", "minLength": 1, "description": "Original unpacked DOS file"},
        "runtime_base": {"type": "string", "pattern": "^[a-fA-F0-9]{1,4}$"},
        "overlay_segments": {"type": "array", "items": {"type": "string"},
                             "description": "DOS overlay placements as UNIT=HEX"},
        "runtime_loads": {"type": "array", "items": {"type": "string"},
                          "description": "Linear runtime placements as UNIT=HEX or UNIT=unmapped"},
    }),
}


def _evidence_tool(name: str) -> dict:
    description, properties = _EXPORT_EVIDENCE[name]
    return {"name": name, "title": f"retrore {name.replace('_', '-')}", "description": description + ".",
            "inputSchema": {"$schema": DIALECT, "type": "object",
                            "properties": {"export": _EXPORT, "address": _ADDRESS_TEXT, **properties},
                            "required": ["export", "address"], "additionalProperties": False}}


class _ToolParser(argparse.ArgumentParser):
    """An argument parser that reports errors as invalid tool arguments instead of exiting."""

    def error(self, message: str) -> None:
        raise InvalidArguments(message)


_PROGRAM_TOOLS = {
    "info": "Summarize a program image, as `retrore info --json` does: detect the format, load the program "
            "and any selected disk members, overlays, units, or sectors, and return the program map.",
    "load": "Export a program image, as `retrore load --json` does: write image.bin and map.json to a new "
            "output directory and return the program map. Existing files are never overwritten.",
    "members": "List a disk or container catalog, as `retrore members --json` does, with selectors accepted "
               "by the info and load tools.",
}


def _program_parser(command: str) -> _ToolParser:
    options = member_options() if command == "members" else program_options()
    parser = _ToolParser(prog=f"retrore {command}", parents=[options], add_help=False)
    if command == "load":
        parser.add_argument("-o", "--output", type=Path, required=True, metavar="OUT",
                            help="new or empty directory for image.bin and map.json")
    return parser


def _option_name(action: argparse.Action) -> str:
    if not action.option_strings:
        return action.dest
    return max(action.option_strings, key=len).lstrip("-").replace("-", "_")


def _option_schema(action: argparse.Action) -> dict:
    text = action.help or ""
    if action.metavar and not action.choices:
        text = f"{text} ({action.metavar})" if text else action.metavar
    if isinstance(action, argparse._StoreTrueAction):
        return {"type": "boolean", "description": text}
    value = {"type": "integer"} if action.type is int else {"type": "string"}
    if action.choices:
        value = {"enum": list(action.choices)}
    if isinstance(action, argparse._AppendAction):
        return {"type": "array", "items": value, "description": f"{text}; repeatable"}
    return {**value, "description": text}


def _program_tool(command: str) -> dict:
    properties, required = {}, []
    for action in _program_parser(command)._actions:
        name = _option_name(action)
        properties[name] = _option_schema(action)
        if action.required or not action.option_strings:
            required.append(name)
    properties["program"]["description"] = ("path to the executable, disk image, or raw file; relative paths "
                                            "resolve against the server's working directory")
    return {
        "name": command,
        "title": f"retrore {command}",
        "description": _PROGRAM_TOOLS[command] + " Option values use the CLI's text formats, such as hexadecimal "
                       "addresses and FILE@HEX.",
        "inputSchema": {"$schema": DIALECT, "type": "object", "properties": properties, "required": required,
                        "additionalProperties": False},
    }


def _program_argv(command: str, arguments: dict) -> list[str]:
    """Translate tool arguments into the CLI's argument list, so argparse applies the same checks."""
    actions = {_option_name(action): action for action in _program_parser(command)._actions}
    unknown = arguments.keys() - actions.keys()
    if unknown:
        raise InvalidArguments(f"unsupported options for {command}: {', '.join(sorted(unknown))}")
    options, positional = [], []
    for name, value in arguments.items():
        action = actions[name]
        if not action.option_strings:
            if not isinstance(value, str) or not value:
                raise InvalidArguments(f"{name} must be a nonempty path string")
            positional.append(value)
            continue
        flag = max(action.option_strings, key=len)
        if isinstance(action, argparse._StoreTrueAction):
            if type(value) is not bool:
                raise InvalidArguments(f"{name} must be a boolean")
            options += [flag] if value else []
            continue
        repeated = isinstance(action, argparse._AppendAction)
        if repeated and not isinstance(value, list):
            raise InvalidArguments(f"{name} must be a list")
        for item in value if repeated else [value]:
            if action.type is int and type(item) is int:
                item = str(item)
            if not isinstance(item, str):
                raise InvalidArguments(f"{name} must use {'integers' if action.type is int else 'strings'}")
            # FLAG=VALUE keeps a value that starts with "-" from being read as an option.
            options.append(f"{flag}={item}")
    return [*options, "--", *positional]


def _call_program(command: str, arguments: dict) -> dict:
    args = _program_parser(command).parse_args(_program_argv(command, arguments))
    if command == "members":
        return inspect_members(args.program, args.format, args.apple2_disk_order, args.overlay,
                               pc98_disk=args.pc98_disk)
    args.command = command
    image, program_map, _, pascal_capture = build_program(args)
    if command == "load":
        _export_image(args.output, image, program_map, pascal_capture)
    return program_map


def tools() -> list[dict]:
    """Return every tool definition in a stable order."""
    definitions = query_definitions()
    reserved = {"batch", "annotate", "compare", "case_chain", "call", "decode", "where_is", "relocations", "lookup", "strings", *_EXPORT_EVIDENCE, *_PROGRAM_TOOLS,
                "doctor"} & definitions.keys()
    if reserved:
        raise RuntimeError(f"query names collide with adapter tools: {', '.join(sorted(reserved))}")
    document = query_schema()
    return [*(_query_tool(command, definition, document) for command, definition in definitions.items()),
            _batch_tool(document), _annotate_tool(), _compare_tool(), _where_is_tool(), _case_chain_tool(), _call_tool(), _decode_tool(), _relocations_tool(), _lookup_tool(), _strings_tool(),
            *map(_evidence_tool, _EXPORT_EVIDENCE), *map(_program_tool, _PROGRAM_TOOLS),
            _doctor_tool()]


def _project(arguments: dict) -> Path:
    project = arguments.get("project")
    if not isinstance(project, str) or not project:
        raise InvalidArguments("project must be a nonempty path string")
    return Path(project)


def _timeout(arguments: dict, default: float | None) -> float | None:
    if "timeout" not in arguments:
        return default
    if arguments["timeout"] is None:
        # Passing None to the query functions would disable the budget; require a number instead.
        raise InvalidArguments("timeout: expected a nonnegative number of seconds")
    try:
        return check_timeout(arguments["timeout"])
    except GhidraError as error:
        raise InvalidArguments(f"timeout: {error}") from None


_project_locks: dict[Path, threading.Lock] = {}
_project_locks_guard = threading.Lock()


@contextlib.contextmanager
def _project_session(project: Path):
    """Wait for other calls on the same project, giving up if this call is cancelled meanwhile."""
    with _project_locks_guard:
        key = project.resolve()
        lock = _project_locks.setdefault(key.with_name(key.name.removesuffix(".gpr")), threading.Lock())
    while not lock.acquire(timeout=0.2):
        check_cancelled("query")
    try:
        check_cancelled("query")
        yield
    finally:
        lock.release()


def _call_query(command: str, arguments: dict) -> dict:
    project, timeout = _project(arguments), _timeout(arguments, QUERY_TIMEOUT)
    program = _optional(arguments, "program", str)
    request = {name: value for name, value in arguments.items() if name not in ("project", "program", "timeout")}
    if "command" in request:
        raise InvalidArguments(f"the tool name selects the command; remove command from the {command} arguments")
    with _project_session(project):
        return query(project, {"command": command, **request}, timeout=timeout, program=program)


def _call_batch(arguments: dict) -> dict:
    unknown = arguments.keys() - {"project", "program", "requests", "timeout"}
    if unknown:
        raise InvalidArguments(f"unsupported options for batch: {', '.join(sorted(unknown))}")
    project, timeout = _project(arguments), _timeout(arguments, None)
    with _project_session(project):
        return query_batch(project, arguments.get("requests"), timeout=timeout,
                           program=_optional(arguments, "program", str))


def _export_arguments(tool: str, arguments: dict, allowed: set[str]) -> Path:
    unknown = arguments.keys() - {"export", *allowed}
    if unknown:
        raise InvalidArguments(f"unsupported options for {tool}: {', '.join(sorted(unknown))}")
    export = arguments.get("export")
    if not isinstance(export, str) or not export:
        raise InvalidArguments("export must be a nonempty path string")
    return Path(export)


def _optional(arguments: dict, name: str, kind: type) -> object:
    value = arguments.get(name)
    if value is not None and (type(value) is not kind or (kind is str and not value)):
        raise InvalidArguments(f"{name} must be a {'nonempty string' if kind is str else kind.__name__}")
    return value


def _call_where_is(arguments: dict) -> dict:
    export = _export_arguments("where_is", arguments, {
        "bytes", "string", "constant", "width", "pointer", "pointer_kinds", "encoding", "ignore_case", "file_offsets"})
    file_offsets = bool(_optional(arguments, "file_offsets", bool))
    if ("encoding" in arguments or arguments.get("ignore_case")) and "string" not in arguments:
        raise InvalidArguments("encoding and ignore_case require string")
    if "pointer_kinds" in arguments and "pointer" not in arguments:
        raise InvalidArguments("pointer_kinds requires pointer")
    if "pointer" in arguments:
        if any(name in arguments for name in ("bytes", "string", "constant", "width")):
            raise InvalidArguments("specify exactly one of bytes, string, constant, or pointer")
        kinds = arguments.get("pointer_kinds")
        if kinds is not None and (not isinstance(kinds, list) or not kinds
                                  or any(not isinstance(kind, str) for kind in kinds)):
            raise InvalidArguments("pointer_kinds must be a nonempty list of " + ", ".join(POINTER_KINDS))
        return find_pointers(export, _optional(arguments, "pointer", str), kinds=tuple(kinds) if kinds else None,
                             file_offsets=file_offsets)
    if "string" in arguments and not any(name in arguments for name in ("bytes", "constant", "width")):
        return find_text(export, arguments["string"], encoding=_optional(arguments, "encoding", str),
                         ignore_case=bool(_optional(arguments, "ignore_case", bool)), file_offsets=file_offsets)
    pattern, width = search_pattern(hex_bytes=arguments.get("bytes"), string=arguments.get("string"),
                                    constant=arguments.get("constant"), width=arguments.get("width"))
    return find_bytes(export, pattern, width=width, file_offsets=file_offsets)


def _call_relocations(arguments: dict) -> dict:
    export = _export_arguments("relocations", arguments, {"unit", "at", "target", "size", "limit", "offset"})
    return find_relocations(
        export, unit=_optional(arguments, "unit", str), at=_optional(arguments, "at", str),
        target=_optional(arguments, "target", str), size=_optional(arguments, "size", int),
        limit=_optional(arguments, "limit", int), offset=_optional(arguments, "offset", int) or 0,
    )


def _call_lookup(arguments: dict) -> dict:
    export = _export_arguments("lookup", arguments, {"name", "address", "ignore_case", "limit"})
    return lookup_symbols(
        export, name=_optional(arguments, "name", str), address=_optional(arguments, "address", str),
        ignore_case=bool(_optional(arguments, "ignore_case", bool)), limit=_optional(arguments, "limit", int),
    )


def _call_evidence(name: str, arguments: dict) -> dict:
    export = _export_arguments(name, arguments, {"address", *_EXPORT_EVIDENCE[name][1]})
    address = _optional(arguments, "address", str)
    if address is None:
        raise InvalidArguments("address is required")
    original = _optional(arguments, "source_file", str)
    source_file = Path(original) if original is not None else None
    if name == "bytes":
        size = _optional(arguments, "size", int)
        return inspect_bytes(export, address, size=32 if size is None else size, source_file=source_file)
    runtime_base = _optional(arguments, "runtime_base", str)
    segments = arguments.get("overlay_segments", [])
    if not isinstance(segments, list) or any(not isinstance(value, str) for value in segments):
        raise InvalidArguments("overlay_segments must be an array of UNIT=HEX assignments")
    loads = arguments.get("runtime_loads", [])
    if not isinstance(loads, list) or any(not isinstance(value, str) for value in loads):
        raise InvalidArguments("runtime_loads must be an array of UNIT=HEX or UNIT=unmapped assignments")
    try:
        base = _hex_segment(runtime_base) if runtime_base is not None else None
    except argparse.ArgumentTypeError as error:
        raise InvalidArguments(str(error)) from error
    return map_address(export, address, space=_optional(arguments, "space", str) or "logical",
                       source=_optional(arguments, "source", str), member=_optional(arguments, "member", str),
                       runtime_base=base, overlay_segments=_overlay_segments(segments),
                       runtime_loads=_runtime_loads(loads), source_file=source_file,
                       offset_kind=_optional(arguments, "offset_kind", str),
                       state=_optional(arguments, "state", str),
                       all_states=_optional(arguments, "all_states", bool) or False)


def call_tool(name: str, arguments: dict) -> dict:
    """Run a tool and return an MCP CallToolResult. Unknown tool names raise UnknownTool."""
    if name == "batch":
        run = _call_batch
    elif name == "annotate":
        run = _call_annotate
    elif name == "where_is":
        run = _call_where_is
    elif name == "relocations":
        run = _call_relocations
    elif name == "compare":
        run = _call_compare
    elif name == "case_chain":
        run = _call_case_chain
    elif name == "call":
        run = _call_routine
    elif name == "decode":
        run = _call_decode
    elif name == "lookup":
        run = _call_lookup
    elif name == "doctor":
        run = _call_doctor
    elif name == "strings":
        run = _call_strings
    elif name in _EXPORT_EVIDENCE:
        def run(arguments: dict) -> dict:
            return _call_evidence(name, arguments)
    elif name in _PROGRAM_TOOLS:
        def run(arguments: dict) -> dict:
            return _call_program(name, arguments)
    elif name in query_definitions():
        def run(arguments: dict) -> dict:
            return _call_query(name, arguments)
    else:
        raise UnknownTool(name)
    try:
        report, failed = run(arguments), False
    except HANDLED_ERRORS as error:
        report, failed = error_report(error), True
    return {"content": [{"type": "text", "text": json.dumps(report)}], "structuredContent": report,
            "isError": failed}


class Server:
    """Answer JSON-RPC messages; one instance serves one stdio connection."""

    def __init__(self) -> None:
        self.legacy_version: str | None = None
        self.info = {"name": "retrore", "title": "retrore", "version": server_version()}
        # Cancellation events of tool calls in progress, by request id.
        self.calls: dict[object, threading.Event] = {}
        self._calls_guard = threading.Lock()
        # Notes once in a tool reply when a newer retrore is installed than this server runs.
        self.updates = doctor.UpdateWatch()

    def begin_call(self, identifier: object) -> threading.Event | None:
        """Register a tool call in progress, or return None if its id is already in use."""
        with self._calls_guard:
            if identifier in self.calls:
                return None
            event = self.calls[identifier] = threading.Event()
            return event

    def end_call(self, identifier: object) -> None:
        with self._calls_guard:
            self.calls.pop(identifier, None)

    def handle(self, message: object) -> dict | None:
        """Return the response to one decoded message, or None for a notification."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
            identifier = message.get("id") if isinstance(message, dict) else None
            if isinstance(message, dict) and "method" not in message and ("result" in message or "error" in message):
                return None  # A response to a request we never send; ignore it.
            return _error(identifier if _valid_id(identifier) else None, INVALID_REQUEST, "Invalid Request")
        if "id" not in message:
            self._notify(message["method"], message.get("params"))
            return None
        identifier = message["id"]
        if not _valid_id(identifier):
            return _error(None, INVALID_REQUEST, "request id must be a string or integer")
        params = message.get("params", {})
        if not isinstance(params, dict):
            return _error(identifier, INVALID_PARAMS, "params must be an object")
        try:
            result = self._dispatch(message["method"], params)
        except _RpcError as error:
            return _error(identifier, error.code, error.message, error.data)
        except Exception as error:  # noqa: BLE001 - a bug must not end the session.
            return _error(identifier, INTERNAL_ERROR, f"internal error: {type(error).__name__}: {error}")
        return {"jsonrpc": "2.0", "id": identifier, "result": result}

    def _notify(self, method: str, params: object) -> None:
        # notifications/initialized needs no action. A cancelled call stops its headless Ghidra run.
        if method == "notifications/cancelled" and isinstance(params, dict):
            with self._calls_guard:
                event = self.calls.get(params.get("requestId"))
            if event is not None:
                event.set()

    def _dispatch(self, method: str, params: dict) -> dict:
        if method == "initialize":
            return self._initialize(params)
        if method == "ping":
            return {}
        meta = params.get("_meta")
        modern = isinstance(meta, dict) and _META_VERSION in meta
        if modern:
            self._check_modern(meta)
        elif method != "server/discover" and self.legacy_version is None:
            raise _RpcError(INVALID_PARAMS, f"missing {_META_VERSION} in _meta; send it with each request "
                                            "or open the connection with initialize")
        if method == "server/discover":
            result = {"supportedVersions": list(SUPPORTED_VERSIONS), "capabilities": _capabilities(),
                      "instructions": INSTRUCTIONS, "ttlMs": _CACHE_TTL_MS, "cacheScope": "public"}
        elif method == "tools/list":
            result = {"tools": tools()}
            if modern:
                result |= {"ttlMs": _CACHE_TTL_MS, "cacheScope": "public"}
        elif method == "tools/call":
            name, arguments = params.get("name"), params.get("arguments", {})
            if not isinstance(name, str):
                raise _RpcError(INVALID_PARAMS, "tools/call needs a tool name")
            if not isinstance(arguments, dict):
                raise _RpcError(INVALID_PARAMS, "tool arguments must be an object")
            try:
                result = call_tool(name, arguments)
            except UnknownTool:
                raise _RpcError(INVALID_PARAMS, f"Unknown tool: {name}") from None
            if note := self.updates.note():
                result = {**result, "content": [*result["content"], {"type": "text", "text": note}]}
        else:
            raise _RpcError(METHOD_NOT_FOUND, f"Method not found: {method}")
        if modern or method == "server/discover":
            result = {"resultType": "complete", **result,
                      "_meta": {**result.get("_meta", {}), _META_SERVER: self.info}}
        return result

    def _initialize(self, params: dict) -> dict:
        requested = params.get("protocolVersion")
        self.legacy_version = requested if requested in LEGACY_VERSIONS else LEGACY_VERSIONS[0]
        return {"protocolVersion": self.legacy_version, "capabilities": _capabilities(), "serverInfo": self.info,
                "instructions": INSTRUCTIONS}

    def _check_modern(self, meta: dict) -> None:
        requested = meta[_META_VERSION]
        if requested not in MODERN_VERSIONS:
            raise _RpcError(UNSUPPORTED_VERSION, "Unsupported protocol version",
                            {"supported": list(SUPPORTED_VERSIONS), "requested": requested})
        if not isinstance(meta.get(_META_CAPABILITIES), dict):
            raise _RpcError(INVALID_PARAMS, f"missing {_META_CAPABILITIES} in _meta")


class _RpcError(Exception):
    def __init__(self, code: int, message: str, data: object = None) -> None:
        super().__init__(message)
        self.code, self.message, self.data = code, message, data


def _valid_id(identifier: object) -> bool:
    return isinstance(identifier, str) or (isinstance(identifier, int) and not isinstance(identifier, bool))


def _capabilities() -> dict:
    return {"tools": {"listChanged": False}}


def _error(identifier: object, code: int, message: str, data: object = None) -> dict:
    error = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": identifier, "error": error}


def _is_tool_call(message: object) -> bool:
    return (isinstance(message, dict) and message.get("jsonrpc") == "2.0" and message.get("method") == "tools/call"
            and _valid_id(message.get("id")))


def serve(stdin: IO[bytes] | None = None, stdout: IO[str] | None = None,
          workers: int = MAX_CONCURRENT_CALLS, *, use_worker: bool = True) -> int:
    """Serve newline-delimited JSON-RPC on stdio until stdin closes and calls in progress finish.

    Tool calls run on worker threads and may answer out of order; other messages are answered in order.
    A call cancelled with notifications/cancelled stops its headless Ghidra run and sends no response.
    With use_worker, each project's queries go to one persistent Ghidra worker that stays open between
    calls (see retrore.worker); it stops after the idle timeout and when the server exits.
    """
    with contextlib.ExitStack() as stack:
        stack.enter_context(doctor.process_record("mcp"))  # lets `retrore doctor` find servers on older code
        if use_worker:
            stack.enter_context(worker.hosting("mcp"))
            stack.enter_context(_exit_on_termination())
        return _serve(stdin, stdout, workers)


@contextlib.contextmanager
def _exit_on_termination():
    """Turn SIGTERM and SIGHUP into SystemExit so the server stops its workers before exiting."""
    previous = {}
    if threading.current_thread() is threading.main_thread() and hasattr(signal, "SIGHUP"):
        for number in (signal.SIGTERM, signal.SIGHUP):
            if signal.getsignal(number) is signal.SIG_DFL:
                previous[number] = signal.signal(number, _exit_on_signal)
    try:
        yield
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


def _exit_on_signal(number: int, frame: object) -> None:
    raise SystemExit(128 + number)


def _serve(stdin: IO[bytes] | None, stdout: IO[str] | None, workers: int) -> int:
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout
    server = Server()
    output = threading.Lock()

    def write(response: dict) -> None:
        with output:
            stdout.write(json.dumps(response) + "\n")
            stdout.flush()

    def run(message: dict, event: threading.Event) -> None:
        try:
            with cancellable(event):
                response = server.handle(message)
        finally:
            server.end_call(message["id"])
        if not event.is_set():
            write(response)

    # Only protocol messages may reach stdout; anything else printed during a call goes to stderr.
    with contextlib.redirect_stdout(sys.stderr), ThreadPoolExecutor(workers, "retrore-mcp") as pool:
        for line in stdin:
            if not line.strip():
                continue
            try:
                message = json.loads(line)
            except (UnicodeError, ValueError):
                response = _error(None, PARSE_ERROR, "Parse error")
            else:
                if _is_tool_call(message):
                    event = server.begin_call(message["id"])
                    if event is not None:
                        pool.submit(run, message, event)
                        continue
                    response = _error(message["id"], INVALID_REQUEST, "request id is already in use by a call "
                                                                      "in progress")
                else:
                    response = (_error(None, INVALID_REQUEST, "JSON-RPC batches are not supported")
                                if isinstance(message, list) else server.handle(message))
            if response is not None:
                write(response)
    return 0
