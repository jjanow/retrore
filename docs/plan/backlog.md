# Backlog (open items)

Item IDs never change. PLAN.md lists them in order; details live here.

## After 1.3.0: links with REA

REA (`morluto/rea`, third-party) loads plain DOS MZ and COM files through Ghidra at a fixed segment; it does
not load overlays, packed executables, or retro disk images, which retrore does. Its CONTRIBUTING.md wants a
proposal issue first, docs changes within existing scope need no advance decision, new providers do, PR
titles follow Conventional Commits, and the human owner ticks the readiness box. Post as `jjanow`; no AI
attribution. Explore in this order:

### LINK-2 · Docs pointer

PR [morluto/rea#19332](https://github.com/morluto/rea/pull/19332), opened 2026-12-12 (branch
`docs/dos-overlay-exporter-pointer` on the `jjanow/rea` fork), refs #19331 (LINK-1, done). It adds one
paragraph to the coverage boundaries in `docs/providers/ghidra-dos.md`: overlay code stays unmapped, disk
images are not admitted, retrore can export them for Ghidra, and its output is not an REA target. Checked
with REA's pinned `oxfmt@0.80.0 --check`, `npm run docs:check` and `npm run docs:build` (Node 24.22.1 per
their `.nvmrc`; both pass). Author checklist ticked too. Readiness boxes ticked and the PR marked
ready on the user's explicit instruction (2026-12-12). Done when it is merged or closed. If maintainers decline the pointer in #19331, close it.

### LINK-3 · Interop

Only if the reply on #19331 shows interest: REA opening a retrore export (`image.bin` and `map.json`, with segments and
overlay units). REA's raw-binary mode maps the complete file at one caller-supplied address, so this is a new feature needing their
scope decision. A REA showcase fits only if REA itself did the work on a case.
