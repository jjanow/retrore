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
| AGENT-1 | [Name and comment in one call](#agent-1--name-and-comment-in-one-call) | Complete (ships in 1.3.0) | None |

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
