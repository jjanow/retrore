# Done deliverables

The finished deliverables with their questions and acceptance checks, moved out of PLAN.md (2026-12-09).
Deliverable IDs never change (grep `^### DOS-1` here). Links are repointed for this folder.

## Deliverables

| ID | Deliverable | State | Depends on |
|---|---|---|---|
| DOS-1 | [Reproduce one static cross-overlay call](../dos-overlay-call.md) | Complete | None |
| DOS-2 | [Reproduce one observed call from a reused overlay window](../dos-overlay-trace.md) | Complete | None |
| DOS-3 | [Measure the cost of the DOS-1 answer](../benchmarks.md#static-overlay-call-dos-3) | Complete | DOS-1 |
| X1-1 | [Export X1turbo banked memory and device ports](../../README.md#x1turbo-memory-banks-and-devices) | Complete | None |
| PC98-1 | [Catalog and load PC-98 FAT12 members with byte provenance](../../README.md#nec-pc-98-loader) | Complete | None |
| DOS-4 | [Oracle and pairing tools from Gold Box feedback](#dos-4--oracle-and-pairing-tools) | Complete (1.2.0) | None |
| REL-1 | [Cut release time](#rel-1--cut-release-time) | Complete (1.3.0 release: 18 min 52 s) | None |
| AGENT-1 | [Name and comment in one call](#agent-1--name-and-comment-in-one-call) | Complete (1.3.0) | None |
| AGENT-2 | [Call path between two routines](#agent-2--call-path-between-two-routines) | Complete (1.3.0) | None |
| AGENT-3 | [Strings inventory](#agent-3--strings-inventory) | Complete (1.3.0) | None |
| AGENT-4 | [Setup and health check](#agent-4--setup-and-health-check-retrore-doctor) | Complete (1.3.0) | None |
| LINK-1 | [REA proposal issue](#link-1--rea-proposal-issue) | Complete (issue open, awaiting reply) | None |
| LINK-2 | [REA docs pointer](#link-2--rea-docs-pointer) | Complete (merged 2026-12-13) | LINK-1 |

### DOS-1 · Static cross-overlay call

**Question.** Which routine does the Pool of Radiance DOS v1.3 loot handler call at
`GAME.OVR` file offset `0x65b4`?

**Deliver.** A runnable walkthrough in `docs/dos-overlay-call.md` from `load` through Ghidra import,
a focused JSON query, and `retrore bytes`. Reuse the
[Pool of Radiance tests](../../tests/test_targets.py) and `RETRORE_POR_DIR`.

**Done when.** The query identifies `tpov_0085:0ab3` at `GAME.OVR` offset `0x21aed`,
and the walkthrough shows how to check the call instruction and its loader rewrite against
the original overlay bytes. Validate the walkthrough from a fresh project on the opt-in release.

### DOS-2 · Observed call from a reused overlay window

**Question.** Which LINK member issues the wilderness encounter call in Phantasie III DOS,
and where is the call instruction in `MAIN.EXE`?

**Deliver.** A runnable walkthrough in `docs/dos-overlay-trace.md` using the decline case of
the [wilderness encounter trace test](../../tests/test_phantasie_iii_dungeon.py) with `RETRORE_PH3_DIR`.
Use its ordered load manifest and `trace --evidence --json`.

**Done when.** The report shows the observed `link_0003:0239` → `root:de54` call after member 3
replaces the prefix of member 2's window. The caller's reported file offset falls in member 3's
span, and reading `MAIN.EXE` at that offset confirms the original byte. The walkthrough uses the
active trace state and cites the observed edge as evidence.

### DOS-3 · Cost of the static answer

**Deliver.** One reproducible measurement of DOS-1 on its imported Pool of Radiance project.
Compare full, one-shot JSON queries with focused queries on a persistent worker. Reuse
[`tools/bench.py`](../../tools/bench.py) where it fits.

**Done when.** Both paths return the same callee and the same instruction and file evidence.
Record the exact requests, median query time over three runs per path, Ghidra launch counts, and
total JSON bytes read by the agent. Record worker startup separately. With the worker warm, the
focused path has lower median query time, fewer JSON bytes, and zero Ghidra launches.
Use JSON bytes as a proxy for context size and report them as bytes.

### X1-1 · Banked memory and device ports

Export the X1turbo CPU view for a caller-supplied bank control value and resolve device references
in Ghidra. A synthetic export checks which RAM is visible and maps a device write back to its
instruction bytes.

### PC98-1 · FAT12 members

Catalog and load PC-98 FAT12 members at supplied segments. A synthetic export checks that a byte
in a fragmented member maps to its precise offset in the original floppy image.

### DOS-4 · Oracle and pairing tools

Requested on 2026-12-12 from work on two Turbo Pascal 6 games that share an engine. That project's
scripts re-implemented what retrore lacked: a persistent unicorn harness with Pascal stack arguments
and `retf N` traps, used by about 60 oracle scripts (the EXEPACK expansion in it was incidental,
since `retrore load` already expands EXEPACK); a file offset converter; a cross-project routine pairer;
hand-written decoders for data-segment tables; and reading compare chains from disassembly.

- `SOURCE@OFFSET` file addresses in every export tool; `where-is --file-offsets`.
- `compare`: `instructions_except_constants`, `aligned_calls`, and `unit_order` signals (the
  fingerprint script now emits `skeleton` and `call_order`); `compare` as an MCP tool.
- `case-chain` (CLI and MCP): a compare chain as value ranges to targets.
- `emulator.Session`, `call --arg/--stub/--near-stub/--before/--ds`, `ds:` addresses, and `call` as
  an MCP tool. Turbo Pascal's data segment comes from its System startup.
- `decode` (CLI and MCP): typed records and tables, `ds:` addresses.

Checks (opt-in data, nothing committed): the Session port of an after-combat summary oracle wrote
output byte-identical to the original harness (192 cases, 960 logged calls), and a table-building
routine left the same 68 far pointers. `case-chain` read both games' script-opcode dispatchers as
0x00–0x3D and 0x00–0x40, each without 0x1F, matching the project's notes. `compare` went from 182
to 647 pairs (details and caveats in [validation](../validation.md)). Synthetic tests cover each tool.

### AGENT-1 · Name and comment in one call

**Question.** An agent has worked out what a routine or global is; it should record that in the Ghidra
project right away, so later `decomp`, `callers`, and `context` output reads better. Before this only
`annotations import` of a whole document could write.

**Delivered (2026-12-12).** `retrore annotate` and the MCP tool `annotate`: `--function`, `--label`,
`--plate`/`--pre`/`--eol`/`--post ADDR=…` or `--edits FILE` (up to 256), preview by default, `--apply`,
and `--replace` (user, 2026-12-12) to replace a different manual function name or comment. The read-only
`edits` mode of `RetroreQuery.java` resolves addresses as queries do and builds a version 1 annotation
document, previewed through the worker; apply stops the worker and replays that same document with
`RetroreAnnotations.java` in a writable launch. A label at a function entry is refused (Ghidra would
rename the function); use `--function`.

**Check.** `test_annotate_names_and_comments_by_address` (tests/test_evidence.py): rename, comments,
`decomp` shows the name, `annotations export` round-trips, conflicts, replace.
`test_annotate_previews_in_the_worker_and_applies_after_stopping_it` (tests/test_worker.py, Windows tier
too): the preview runs in the hosted worker, apply stops it, the next query starts a new one. A manual
run through `retrore mcp` previewed in 0.0 s and applied in 3.4 s.

### AGENT-2 · Call path between two routines

**Question.** How does routine A reach routine B (for example, a script dispatcher reaching a drawing
routine)? `callgraph` only walks outward from one routine.

**Delivered (2026-12-12).** Query `callpath FROM TO` (CLI, MCP, `batch`): breadth-first walk from A
(`max_depth` 1–16, `max_nodes` up to 4096), distances back from B over the explored edges, then simple
paths shortest first (`limit` up to 64, search budget 200,000 steps). Edges: calls (direct, call tables,
proved indirect), jumps that leave a routine (tail jumps, overlay stubs), and candidate targets of
unresolved indirect sites from `retrore.indirect`, marked `CANDIDATE` with their evidence; at each
length, paths without candidate steps come first; `proved_only` drops candidates. Each step groups every
site between the two routines. Ghidra makes a stub a thunk, so it carries its overlay target's name.

**Check.** tests/test_callpath.py: a synthetic export whose only path from the entry runs through a
jump-table case, a far call to an overlay stub, the stub's far jump, and a call in the overlay (4
steps; reverse direction and `--max-depth 3` find none); and a candidate step from `call far ss:[0]`
that `--proved-only` removes. Pool of Radiance `START.EXE`: three 4-step paths in about 0.2 s warm.

### AGENT-3 · Strings inventory

**Question.** What text does this unit hold, and which code uses it? `where-is --string` only finds known
text.

**Delivered (2026-12-12).** `retrore strings --export DIR` (MCP `strings`): the platform's encodings
(screen codes opt-in), Pascal, `$` (DOS and PC-98), zero-terminated, and plain forms, minimum length,
an overlap rule (each byte in one string; Pascal, dollar, zero, plain), a noise filter, paging, and
`--file-offsets`. With `--project`, one Ghidra batch per page reports references to any byte of each
string (new `xrefs --size N`) and instructions whose immediate operand can hold its address (new
`immediates` query), since Ghidra records no reference for `mov dx, offset msg`.

**Check.** tests/test_strings.py: DOS forms, CP437, PETSCII and shifted PETSCII in one export,
Shift-JIS, filters, paging, CLI against MCP; Ghidra tests for a READ reference and a CS immediate on MZ
and for `lda` on C64. Pool of Radiance with `GAME.OVR`: 1,177 strings; in `tpov_0085` 74 of 75 have a
reference or an immediate. Known noise: DS immediates near offset 0 match small constants.

### AGENT-4 · Setup and health check (`retrore doctor`)

**Question.** Is this installation ready, and is anything running stale code? (Running MCP servers kept
1.1 code after a redeploy.)

**Delivered (2026-12-12).** `retrore doctor [--offline] [--repo CHECKOUT] [--json]` (MCP `doctor`,
offline by default): python, dependencies, ghidra (missing is a warning; user, 2026-12-12), java against
Ghidra's minimum, deployment `COMMIT` against `main`, MCP servers and workers on older code, and the
latest GitHub release (one request, 3 s timeout; failure is a warning; never installs anything). Exit 1
only on `error`. `retrore mcp` and worker daemons write `proc-PID.json` records (version, commit, install
time) in the worker runtime directory and remove them on exit; servers from 1.2.0 or older are not
visible. A running MCP server appends a one-time note to a tool result when newer code is installed.

**Check.** tests/test_doctor.py (14 tests): synthetic `GHIDRA_HOME`, `JAVA_HOME`, and deploy directories,
fake stale worker and MCP records, stubbed release responses (newer, same, unreachable), the update note
in a real `serve()` session. No network in the suite.

### REL-1 · Cut release time

The 1.2.0 release took about 75 minutes (2026-12-12): a 25-minute local full suite with Ghidra, then release
CI ran the same suite again on Linux and twice on Windows, one test at a time. Target: 20 to 30 minutes, with
no step waiting on the agent.

Status 2026-12-12: done. Steps 1, 2, 4 and 5 are in place (see docs/releasing.md); step 3 was not needed.

1. Done. Release steps: no local full Ghidra suite before a release; CI owns the full run on the tested wheel.
2. Done. Parallel tests with `pytest-xdist`: two local splits passed (`-n 8` 9 min 23 s, `-n 6` 8 min 48 s,
   both 610 passed, 95 skipped; serial 24 min 56 s). Release CI runs `-n auto`. No test needed a serial mark.
3. Deferred; revisit after the first tiered CI run (the 1.3.0 release; user, 2026-12-12). Sharing Ghidra imports: only a trivial C64 import was timed (about 5 s); the
   larger DOS and X68k imports were not. The duration profile suggests the slow tests spend their time
   in repeated headless launches (annotation scripts, queries, compare), not imports. Most imports in the
   named files are of distinct programs and many tests mutate their project. Copying a project to a new
   name does work, if needed later. The parallel run is bounded by `test_layout_recovers_a_record_array`
   (about 2 min). Revisit if that run is still slow on Linux.
4. Done. CI tiers: Linux runs the smoke test (`tools/smoke_test.py`) and the full suite with Ghidra in
   parallel; Windows runs the suite without Ghidra, the smoke test, and the worker and MCP Ghidra tests.
   Other Ghidra tests (including paths with spaces) now run on Linux only.
5. Done. Publish from CI: `gh workflow run release-ci.yml --ref main -f publish=true` checks the notes
   (`docs/release-notes/X.Y.Z.md`) and that the tag is new, and after both test jobs pass tags the commit,
   creates the release with the tested wheel, and sets the notes plus the run and changelog links.
   Checked with actionlint (with shellcheck) and the notes assembly by hand; first real run is 1.3.0.

Check: time the 1.3.0 release end to end and record it in docs/benchmarks.md.

**Result (2026-12-12).** The 1.3.0 release workflow ran 18 min 52 s from dispatch to the published release
(run 49041212753): build 9 s; Windows 4 min 20 s; Linux 18 min 15 s, of which the full Ghidra suite took
17 min 34 s (646 passed, 95 skipped, `-n auto`); publish 15 s. No step waited on the agent. Within the
20 to 30 minute target, so shared imports (step 3) are dropped. Details in docs/benchmarks.md.

### LINK-1 · REA proposal issue

Opened [morluto/rea#19331](https://github.com/morluto/rea/issues/19331) on 2026-12-12 as `jjanow`, using the
feature-request form. It describes the gap, which is source-derived from REA's `docs/providers/ghidra-dos.md`:
the import maps only the initialized MZ module, so calls into overlay code (VROOMM, Turbo Pascal, LINK, MOVE)
end at the stubs, and disk images are not admitted. It names retrore as the exporter and asks for a docs
pointer, interop, or neither. The packer decompression is stated plainly and left to the maintainers to
judge, since REA's scope excludes defeating commercial packing. REA was not run on an overlay program.
The issue links the LINK-2 PR.

### LINK-2 · REA docs pointer

PR [morluto/rea#19332](https://github.com/morluto/rea/pull/19332), opened 2026-12-12 (branch
`docs/dos-overlay-exporter-pointer` on the `jjanow/rea` fork), refs #19331 (LINK-1, done). It adds one
paragraph to the coverage boundaries in `docs/providers/ghidra-dos.md`: overlay code stays unmapped, disk
images are not admitted, retrore can export them for Ghidra, and its output is not an REA target. Checked
with REA's pinned `oxfmt@0.80.0 --check`, `npm run docs:check` and `npm run docs:build` (Node 24.22.1 per
their `.nvmrc`; both pass). Author checklist ticked too. Readiness boxes ticked and the PR marked
ready on the user's explicit instruction (2026-12-12).

Merged 2026-12-13 by vincentkoc as squash commit `8c3ef10` on REA's `main`, unedited (the merged file matches
branch commit `adc0768`, +9 lines). Greptile found no issues; the Codex bot review failed on the repo's usage
limit and did not block the merge.
