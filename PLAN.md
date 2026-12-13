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
| [docs/plan/done.md](docs/plan/done.md) | finished deliverables DOS-1 to DOS-4, X1-1, PC98-1, REL-1, AGENT-1 to AGENT-4, LINK-1, LINK-2: table, questions, acceptance checks | when a deliverable ID comes up |
| [docs/plan/backlog.md](docs/plan/backlog.md) | open item LINK-3 (REA) | when picking up an item |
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

The loader, Ghidra import, structured traces, evidence queries, and persistent worker shipped in
[1.0.0](https://github.com/jjanow/retrore/releases/tag/v1.0.0); the agent workflow tools (`annotate`,
`callpath`, `strings`, `doctor`) in [1.3.0](https://github.com/jjanow/retrore/releases/tag/v1.3.0).
The [README](README.md) documents current capabilities, and the
[validation reference](docs/validation.md) records tested formats and original releases.

## Maintenance and new work

Maintain documented behavior and shared JSON contracts for supported platforms. Keep the default
suite self-contained and keep original media and anything extracted from it out of the repository.
Add a new deliverable only when a named reversing question has a reproducible blocker and one
check can show that it is resolved. Platform-wide feature parity is deferred.

## Next, in order

Details in [docs/plan/backlog.md](docs/plan/backlog.md) (grep by ID).

1. Links with REA: LINK-2 docs PR [#19332](https://github.com/morluto/rea/pull/19332) merged 2026-12-13.
   LINK-1 issue [#19331](https://github.com/morluto/rea/issues/19331) is open, waiting on the maintainers;
   LINK-3 interop only if the reply asks for it.

CI runs only for a tagged release or when nothing else can test it (native Windows or Mac runner).

## Parked lane branches

None.

## Open questions for the user

None.

## Last session

2026-12-13 (LINK-2). REA docs PR [#19332](https://github.com/morluto/rea/pull/19332) merged by a maintainer
(squash `8c3ef10`, text unchanged); LINK-2 moved to done.md. Issue [#19331](https://github.com/morluto/rea/issues/19331)
still has no maintainer reply (only two spam comments). Resume by checking #19331 for a LINK-3 answer.
