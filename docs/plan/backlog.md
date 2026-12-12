# Backlog (open items)

Item IDs never change. PLAN.md lists them in order; details live here.

## Before 1.3.0: faster releases

### REL-1 · Cut release time

The 1.2.0 release took about 75 minutes (2026-12-12): a 25-minute local full suite with Ghidra, then release
CI ran the same suite again on Linux and twice on Windows, one test at a time. Target: 20 to 30 minutes, with
no step waiting on the agent.

1. Release steps: no local full Ghidra suite before a release. Locally run the default suite and the Ghidra
   tests for changed areas (as during development); CI owns the full run on the tested wheel.
2. Parallel tests with `pytest-xdist` (6 to 8 workers here, 4 on GitHub runners). Trial 2026-12-12: the full
   suite with Ghidra, `-n 8`, passed first time (610 passed, 95 skipped) in 9 min 23 s against 24 min 56 s
   serial. Left: add `pytest-xdist` to the CI install and `-n auto` to the workflow; a second run with a
   different worker split before relying on it; mark any test that turns out to share state as serial.
3. Share Ghidra imports per test file (module-scoped fixtures) in the import-heavy files: `test_targets`,
   `test_x68k`, `test_amiga`, `test_evidence`, `test_trace`. Three files already do this.
4. Release tiers in CI: the full suite once, on Linux, in parallel; on Windows, only a wheel smoke test (install,
   `--help`, MCP tool list, one Ghidra import and query) plus the Windows-specific worker, MCP, and path tests.
   The full suite is still needed once per release: development runs only the Ghidra tests for changed
   areas, so release CI is the only complete Ghidra integration run.
5. Publish from CI: release notes committed as `docs/release-notes/X.Y.Z.md`; on success the workflow tags
   the commit, creates the release, attaches the tested wheel, and sets the notes. Releases still start only
   by manual dispatch.

Check: time the 1.3.0 release end to end and record it in docs/benchmarks.md.

## 1.3.0: agent workflow tools

Ideas taken from REA's tool surface that fit retrore's scope (2026-12-12). Each builds on existing pieces;
ship them together as 1.3.0, with CLI, MCP, JSON contract, README, and synthetic tests for each.

### AGENT-1 · Name and comment in one call

Question: an agent has worked out what a routine or global is; it should record that in the Ghidra project
right away, so later `decomp`, `callers`, and `context` output reads better. Today only `annotations import`
of a whole document can write.
Shape: a batched write tool (names for functions, labels, and data; plate, pre, and end-of-line comments)
over the persistent worker, with a preview by default and `--apply`, reporting conflicts as
`annotations import` does. Reuse the annotation document format internally.
Check: rename a function and add a comment in a synthetic project, then `decomp` shows the new name and
`annotations export` round-trips it.

### AGENT-2 · Call path between two routines

Question: how does routine A reach routine B (for example, a script dispatcher reaching a drawing routine)?
`callgraph` only walks outward from one routine.
Shape: shortest paths (bounded count and depth) from A to B over direct calls, resolved overlay stubs, and
proved indirect targets, marking edges that rely on candidate indirect targets.
Check: a synthetic program where the only path crosses an overlay stub and a jump table.

### AGENT-3 · Strings inventory

Question: what text does this unit hold, and which code uses it? `where-is --string` only finds known text.
Shape: list strings per unit in the platform's encodings (CP437, PETSCII, Shift-JIS, ATASCII, …), Pascal
length-prefixed and zero-terminated forms, minimum length, with referencing instructions when a Ghidra
project is given. Paged, `--json`.
Check: synthetic export with strings in two encodings and one referenced from code.

### AGENT-4 · Setup and health check (`retrore doctor`)

Question: is this installation ready, and is anything running stale code? (2026-12-12: running MCP servers
kept 1.1 code after a redeploy.)
Shape: check Python dependencies, `GHIDRA_HOME` and Java, the deployed commit against `main`, and running
workers and MCP servers whose code is older than the installed version; suggest the fix for each. `--json`.
Version check (user, 2026-12-12): compare the installed version with the latest GitHub release (one
unauthenticated request with a short timeout; `--offline` skips it, and a failed request is reported, not an
error) and say how to upgrade. No self-updating: retrore never downloads or installs anything itself.
The MCP server may also note in its replies when a newer version is installed than the one it is running,
since a client has to reconnect to pick it up.
Check: synthetic environment variables, a fake stale worker state file, and a stubbed release response
(newer, same, and unreachable).

## After 1.3.0: links with REA

REA (`morluto/rea`, third-party) loads plain DOS MZ and COM files through Ghidra at a fixed segment; it does
not load overlays, packed executables, or retro disk images, which retrore does. Its CONTRIBUTING.md wants a
proposal issue first, docs changes within existing scope need no advance decision, new providers do, PR
titles follow Conventional Commits, and the human owner ticks the readiness box. Post as `jjanow`; no AI
attribution. Explore in this order:

### LINK-1 · Proposal issue

Open an issue on REA describing the gap (overlay programs show only their root code) and naming retrore
as an existing exporter; ask whether they want a docs pointer, interop, or neither.

### LINK-2 · Docs pointer

If welcome, a `docs:` PR adding a limitations note to `docs/providers/ghidra-dos.md`: overlay executables,
packed EXEs, and disk images are not loaded whole; retrore exports them for Ghidra.

### LINK-3 · Interop

Only if LINK-1 shows interest: REA opening a retrore export (`image.bin` and `map.json`, with segments and
overlay units). REA's raw-binary mode maps one image at one address, so this is a new feature needing their
scope decision. A REA showcase fits only if REA itself did the work on a case.
