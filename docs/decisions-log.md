# Decisions log

User decisions, newest first. Grep by item ID; not read at session start.

## 2026-12-12 (LINK)

- LINK-2: the user asked for LINK-1 and LINK-2 together, so the docs PR was opened with the issue instead
  of waiting for a reply. The user then told me to tick the Author readiness boxes and mark it ready under
  their authority; done, and the user owns that sign-off. If the maintainers
  decline the pointer, close it.

## 2026-12-12

- AGENT-4: a missing Ghidra is a `doctor` warning, not an error (file inspection and export work without it).
- CI: GitHub workflows run only for a tagged release, or when there is no other way to test something,
  such as a native Windows or Mac runner. The six non-release runs from 2026-11-23 and the cancelled first
  1.3.0 attempt were deleted from the Actions list.
- Branches: merged release branches (`release/v1.0.0`, `release/v1.1.0`) and agent branches are pruned,
  local and remote; the `vX.Y.Z` tags keep the released commits.
- REL-1 step 3 (shared imports): dropped; the 1.3.0 release ran in 18 min 52 s.

- AGENT-1: `annotate --replace` (MCP `replace`) may replace a different manual function name or
  comment; without it that stays a conflict, as in `annotations import`.
- REL-1 step 3 (share Ghidra imports between tests): stays deferred. Revisit after the first tiered CI run,
  which is the 1.3.0 release; act on it only if the Linux Ghidra job is still slow there.
