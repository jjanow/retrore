"""Smoke-test an installed retrore: the CLI, the MCP tool list, and one Ghidra import and query.

Usage: python tools/smoke_test.py RETRORE_COMMAND

RETRORE_COMMAND is the installed `retrore` executable (for example a release wheel's venv). The import step
needs GHIDRA_HOME. Uses only the standard library, so it runs with any Python next to the installation.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# JSR $C004, RTS; LDA #$07, STA $D020, RTS: the README's synthetic program, as a C64 PRG at $C000.
PROGRAM = bytes.fromhex("00c0") + bytes.fromhex("2004c060 a907 8d20d0 60")
TIMEOUT = 600


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess:
    print("$", " ".join(command), flush=True)
    result = subprocess.run(command, capture_output=True, text=True, timeout=TIMEOUT, **kwargs)
    if result.returncode != 0:
        sys.exit(f"exit {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result


def mcp_tools(retrore: str) -> list[str]:
    messages = [
        {"jsonrpc": "2.0", "id": 0, "method": "initialize",
         "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
    ]
    result = run([retrore, "mcp"], input="".join(json.dumps(message) + "\n" for message in messages))
    responses = {response.get("id"): response for response in map(json.loads, result.stdout.splitlines())}
    return [tool["name"] for tool in responses[1]["result"]["tools"]]


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    retrore = shutil.which(sys.argv[1]) or sys.exit(f"not found: {sys.argv[1]}")
    run([retrore, "--help"])
    names = mcp_tools(retrore)
    if not {"batch", "decomp", "load"} <= set(names):
        sys.exit(f"MCP tool list is missing core tools: {names}")
    print(f"MCP lists {len(names)} tools")
    if not os.environ.get("GHIDRA_HOME"):
        sys.exit("set GHIDRA_HOME for the Ghidra import and query")

    with tempfile.TemporaryDirectory(prefix="retrore-smoke-", ignore_cleanup_errors=True) as directory:
        root = Path(directory)
        program, export, project = root / "demo.prg", root / "export", root / "project"
        program.write_bytes(PROGRAM)
        run([retrore, "load", str(program), "--entry", "c000", "-o", str(export)])
        run([retrore, "ghidra", "import", str(export), str(project)])
        try:
            result = run([retrore, "callees", "c000", "--project", str(project), "--limit", "1", "--json"])
        finally:
            subprocess.run([retrore, "worker", "stop", "--project", str(project)], capture_output=True, timeout=120)
        callees = json.loads(result.stdout)["callees"]
        if [callee["to_function"]["name"] for callee in callees] != ["FUN_c004"]:
            sys.exit(f"unexpected callees: {result.stdout}")
    print("smoke test passed")


if __name__ == "__main__":
    main()
