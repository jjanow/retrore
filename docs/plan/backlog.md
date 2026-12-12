# Backlog (open items)

Item IDs never change. PLAN.md lists them in order; details live here.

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
