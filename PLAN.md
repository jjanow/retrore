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
| [docs/plan/backlog.md](docs/plan/backlog.md) | open items REL-1, AGENT-1 to AGENT-4 (1.3.0), LINK-1 to LINK-3 (REA) | when picking up an item |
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

Details in [docs/plan/backlog.md](docs/plan/backlog.md) (grep by ID).

1. REL-1 faster releases (parallel tests, shared imports, CI tiers, publish from CI), before 1.3.0.
2. 1.3.0 agent workflow tools, shipped together:
   AGENT-1 name and comment in one call · AGENT-2 call path between two routines ·
   AGENT-3 strings inventory · AGENT-4 `retrore doctor`.
3. After 1.3.0, links with REA: LINK-1 proposal issue → LINK-2 docs pointer → LINK-3 interop (only if wanted).

## Parked lane branches

None.

## Open questions for the user

None.

## Last session

2026-12-12 (release). Published [retrore 1.2.0](https://github.com/jjanow/retrore/releases/tag/v1.2.0)
(DOS-4) on `7d08105` with the CI-tested wheel; [release CI](https://github.com/jjanow/retrore/actions/runs/49012305886)
passed on Linux (22 min) and Windows (47 min). Local Ghidra suite: 610 passed, 95 skipped (25 min serial;
9 min with `pytest -n 8`). Redeployed `~/.local/share/retrore` from that wheel. Planned REL-1 (faster releases,
step 1 done in docs/releasing.md), AGENT-1 to AGENT-4 for 1.3.0 (AGENT-4 includes a release version check),
and LINK-1 to LINK-3 for REA. Resume with REL-1. Running MCP sessions need `/mcp` reconnect for 1.2.0.
