# retrore roadmap (index)

Help LLMs reverse 16-bit real-mode binaries faster and with fewer tokens. Start with a DOS
executable and its overlays, reconstruct the memory layout Ghidra needs, and give the agent a
short answer it can verify at the instruction and, where available, the original file offset.
Mark unknown targets and unavailable source coordinates explicitly. Keep results machine-readable
through the existing JSON CLI and MCP tools.

**This file is the short index: keep it under ~5 KB.** Details live in `docs/plan/`; read them only when
the work needs them.

| File | What's in it | When to read it |
| --- | --- | --- |
| [docs/plan/done.md](docs/plan/done.md) | finished deliverables DOS-1 to DOS-4, X1-1, PC98-1: table, questions, acceptance checks | when a deliverable ID comes up |
| [docs/plan/sessions.md](docs/plan/sessions.md) | older "Last session" entries, newest first | when history matters |
| [docs/validation.md](docs/validation.md) | tested formats and original releases | before opt-in validation |
| [docs/benchmarks.md](docs/benchmarks.md) | measurements (DOS-3 and others) | when cost is in question |

Deliverable IDs never change. Older sessions: `docs/plan/sessions.md`, before that `git log -- PLAN.md`. No decisions file: standing rules are in AGENTS.md.

**Repo:** `jjanow/retrore` (public). Deployed copy via `tools/deploy.sh` (see AGENTS.md).

## Where we are

### Completion target

A shell-capable agent can reproduce the two DOS answers ([done.md](docs/plan/done.md)) from a fresh export. Both answers
carry enough evidence for a reviewer to check them against the input. A single benchmark measures
the cost of answering the static question. The three DOS deliverables met their acceptance checks
on 2026-11-25, and the project moved to maintenance.

The loader, Ghidra import, structured traces, evidence queries, and persistent worker already
shipped in [1.0.0](https://github.com/jjanow/retrore/releases/tag/v1.0.0). Use those entry points.
The [README](README.md) documents current capabilities, and the
[validation reference](docs/validation.md) records tested formats and original releases.

## Maintenance and new work

Maintain documented behavior and shared JSON contracts for supported platforms. Keep the default
suite self-contained and keep original media and anything extracted from it out of the repository.
Add a new deliverable only when a named reversing question has a reproducible blocker and one
check can show that it is resolved. Platform-wide feature parity is deferred.

## Next, in order

None open. Resume when a named reversing question has a reproducible blocker (above).

## Parked lane branches

- `additions-goldbox-feedback`: DOS-4, complete and tested, waiting for the user to merge into `main`.

## Open questions for the user

None.

## Last session

2026-12-12. Added DOS-4 from Gold Box project feedback ([done.md](docs/plan/done.md)): `SOURCE@OFFSET`
addresses and `where-is --file-offsets`; three new `compare` pairing signals and `compare` over MCP;
`case-chain`; the `emulator.Session` API with `call --arg/--stub/--before/--ds` and `call` over MCP;
`decode`. Suite: 543 passed, 158 skipped (Ghidra compare tests also passed with `GHIDRA_HOME`). Checked on
the por13/cotab13 exports and projects (see done.md). Work is on branch `additions-goldbox-feedback`,
not merged; merging to `main` redeploys the MCP server.
