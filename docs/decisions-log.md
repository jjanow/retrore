# Decisions log

User decisions, newest first. Grep by item ID; not read at session start.

## 2026-12-12

- AGENT-1: `annotate --replace` (MCP `replace`) may replace a different manual function name or
  comment; without it that stays a conflict, as in `annotations import`.
- REL-1 step 3 (share Ghidra imports between tests): stays deferred. Revisit after the first tiered CI run,
  which is the 1.3.0 release; act on it only if the Linux Ghidra job is still slow there.
