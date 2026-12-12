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

1. 1.3.0 agent workflow tools, shipped together:
   AGENT-1 name and comment in one call · AGENT-2 call path between two routines ·
   AGENT-3 strings inventory · AGENT-4 `retrore doctor`.
   Release it with the new flow (docs/releasing.md) and time it: that closes REL-1.
2. After 1.3.0, links with REA: LINK-1 proposal issue → LINK-2 docs pointer → LINK-3 interop (only if wanted).

## Parked lane branches

- `agent-1`: AGENT-1 built and tested (`retrore annotate`, MCP `annotate`); not merged to `main` yet.

## Open questions for the user

- AGENT-1: should `annotate` be able to replace an earlier manual name or comment? Today that is a
  conflict, as in `annotations import`.

## Last session

2026-12-12 (REL-1). Release CI is now tiered: Linux runs a wheel smoke test (`tools/smoke_test.py`) and the
full Ghidra suite with `pytest -n auto`; Windows runs the suite without Ghidra, the smoke test, and the worker
and MCP Ghidra tests. `-f publish=true` tags the tested commit and publishes the wheel with
`docs/release-notes/X.Y.Z.md`. Second parallel split passed locally (`-n 6`: 610 passed, 95 skipped, 8 min 48 s).
Deferred shared imports (step 3; revisit after the first tiered CI run): a trivial import takes about 5 s, headless launches dominate. Checked with actionlint
and shellcheck; the new workflow has not run on GitHub yet (no CI without a release). Resume with 1.3.0
(AGENT-1 to AGENT-4), then release it and time it to close REL-1.
