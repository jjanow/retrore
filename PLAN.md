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
| [docs/plan/done.md](docs/plan/done.md) | finished deliverables DOS-1, DOS-2, DOS-3, X1-1, PC98-1: table, questions, acceptance checks | when a deliverable ID comes up |
| [docs/validation.md](docs/validation.md) | tested formats and original releases | before opt-in validation |
| [docs/benchmarks.md](docs/benchmarks.md) | measurements (DOS-3 and others) | when cost is in question |

Deliverable IDs never change. Older sessions: `git log -- PLAN.md` (no session log file yet; the first wrap
after this split starts `docs/plan/sessions.md`). No decisions file: standing rules are in AGENTS.md.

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

None.

## Open questions for the user

None.

## Last session

2026-11-25. Published [retrore 1.1.0](https://github.com/jjanow/retrore/releases/tag/v1.1.0) and
installed the same wheel locally. [Release CI](https://github.com/jjanow/retrore/actions/runs/45683733253)
passed on Linux and Windows with Ghidra 12.2. The local suite passed (529 passed, 158 skipped), and
the installed CLI, Codex MCP, and Claude Code MCP returned the expected callee in a synthetic Ghidra
project. The Claude Code check used a scripted model response. No roadmap items are open. Resume
when a named reversing question has a reproducible blocker.
