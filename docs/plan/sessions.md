# Older sessions (newest first)

## 2026-12-12 (DOS-4)

Added DOS-4 from Gold Box project feedback ([done.md](docs/plan/done.md)): `SOURCE@OFFSET`
addresses and `where-is --file-offsets`; three new `compare` pairing signals and `compare` over MCP;
`case-chain`; the `emulator.Session` API with `call --arg/--stub/--before/--ds` and `call` over MCP;
`decode`. Suite: 543 passed, 158 skipped (Ghidra compare tests also passed with `GHIDRA_HOME`). Checked on
the por13/cotab13 exports and projects (see done.md). Merged to `main`, pushed, and redeployed to
`~/.local/share/retrore`; running MCP servers need a `/mcp` reconnect. Resume when a named reversing
question has a reproducible blocker.

## 2026-11-25

Published [retrore 1.1.0](https://github.com/jjanow/retrore/releases/tag/v1.1.0) and
installed the same wheel locally. [Release CI](https://github.com/jjanow/retrore/actions/runs/45683733253)
passed on Linux and Windows with Ghidra 12.2. The local suite passed (529 passed, 158 skipped), and
the installed CLI, Codex MCP, and Claude Code MCP returned the expected callee in a synthetic Ghidra
project. The Claude Code check used a scripted model response. No roadmap items are open. Resume
when a named reversing question has a reproducible blocker.
