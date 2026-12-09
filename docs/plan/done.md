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
