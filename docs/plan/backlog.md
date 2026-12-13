# Backlog (open items)

Item IDs never change. PLAN.md lists them in order; details live here.

## After 1.3.0: links with REA

REA (`morluto/rea`, third-party) loads plain DOS MZ and COM files through Ghidra at a fixed segment; it does
not load overlays, packed executables, or retro disk images, which retrore does. Its CONTRIBUTING.md wants a
proposal issue first, docs changes within existing scope need no advance decision, new providers do, PR
titles follow Conventional Commits, and the human owner ticks the readiness box. Post as `jjanow`; no AI
attribution. LINK-1 and LINK-2 are done (done.md). Remaining:

### LINK-3 · Interop

Only if the reply on #19331 shows interest: REA opening a retrore export (`image.bin` and `map.json`, with segments and
overlay units). REA's raw-binary mode maps the complete file at one caller-supplied address, so this is a new feature needing their
scope decision. A REA showcase fits only if REA itself did the work on a case.
