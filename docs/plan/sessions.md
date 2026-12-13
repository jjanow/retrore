# Older sessions (newest first)

## 2026-12-12 (LINK-1, LINK-2)

Opened REA issue [#19331](https://github.com/morluto/rea/issues/19331) (gap,
retrore as exporter, asks for a docs pointer, interop, or neither). Opened docs PR
[#19332](https://github.com/morluto/rea/pull/19332) from the `jjanow/rea` fork: one coverage-boundary
paragraph in `docs/providers/ghidra-dos.md`. Verified: REA's pinned `oxfmt --check` passes on the file;
their `docs:check` and `docs:build` pass on their pinned Node. The deployed retrore matches `main` and `doctor` reports 1.3.0 as the latest.
Resume by checking #19331 and #19332 for replies.

## 2026-12-12 (1.3.0)

AGENT-2 `callpath`, AGENT-3 `strings` (with the `immediates` query and `xrefs --size`),
and AGENT-4 `retrore doctor` (missing Ghidra is a warning; user) built, merged, and released as
[retrore 1.3.0](https://github.com/jjanow/retrore/releases/tag/v1.3.0) with AGENT-1. Verified: default
suite 576 passed; Ghidra tests for changed areas 239 passed; release CI (Linux full suite 646 passed,
Windows tiers) and publish in 18 min 52 s, which closes REL-1 (shared imports dropped). Deployed from the
release wheel; `doctor` all ok. Non-release CI runs deleted; merged branches pruned. Running MCP sessions
need `/mcp` to see the new tools. Resume with LINK-1.

## 2026-12-12 (AGENT-1)

Shared imports (REL-1 step 3) stay deferred until the first tiered CI run (the 1.3.0
release); logged in `docs/decisions-log.md`. AGENT-1 done and merged: `retrore annotate` and MCP `annotate`
name functions, label code or data, and add comments by address; preview through the worker, `--apply`,
`--replace` (user decision). Verified: default suite 547 passed; with Ghidra, `test_evidence.py` and
`test_worker.py` 69 passed; manual `retrore mcp` run. Resume with AGENT-2. Running MCP sessions need a
`/mcp` reconnect to see `annotate`.

## 2026-12-12 (REL-1)

Release CI is now tiered: Linux runs a wheel smoke test (`tools/smoke_test.py`) and the
full Ghidra suite with `pytest -n auto`; Windows runs the suite without Ghidra, the smoke test, and the worker
and MCP Ghidra tests. `-f publish=true` tags the tested commit and publishes the wheel with
`docs/release-notes/X.Y.Z.md`. Second parallel split passed locally (`-n 6`: 610 passed, 95 skipped, 8 min 48 s).
Deferred shared imports (step 3; revisit after the first tiered CI run): a trivial import takes about 5 s, headless launches dominate. Checked with actionlint
and shellcheck; the new workflow has not run on GitHub yet (no CI without a release). Resume with 1.3.0
(AGENT-1 to AGENT-4), then release it and time it to close REL-1.

## 2026-12-12 (release 1.2.0)

Published [retrore 1.2.0](https://github.com/jjanow/retrore/releases/tag/v1.2.0)
(DOS-4) on `7d08105` with the CI-tested wheel; [release CI](https://github.com/jjanow/retrore/actions/runs/49012305886)
passed on Linux (22 min) and Windows (47 min). Local Ghidra suite: 610 passed, 95 skipped (25 min serial;
9 min with `pytest -n 8`). Redeployed `~/.local/share/retrore` from that wheel. Planned REL-1 (faster releases,
step 1 done in docs/releasing.md), AGENT-1 to AGENT-4 for 1.3.0 (AGENT-4 includes a release version check),
and LINK-1 to LINK-3 for REA. Resume with REL-1. Running MCP sessions need `/mcp` reconnect for 1.2.0.

## 2026-12-12 (DOS-4)

Added DOS-4 from Gold Box project feedback ([done.md](docs/plan/done.md)): `SOURCE@OFFSET`
addresses and `where-is --file-offsets`; three new `compare` pairing signals and `compare` over MCP;
`case-chain`; the `emulator.Session` API with `call --arg/--stub/--before/--ds` and `call` over MCP;
`decode`. Suite: 543 passed, 158 skipped (Ghidra compare tests also passed with `GHIDRA_HOME`). Checked on
the por13/cotab13 exports and projects (see done.md). Merged to `main`, pushed, and redeployed to
`~/.local/share/retrore`; running MCP servers need a `/mcp` reconnect. Resume when a named reversing
question has a reproducible blocker.

## 2026-11-25

Published [retrore 1.1.0](https://github.com/jjanow/retrore/releases/tag/v1.1.0) and
installed the same wheel locally. [Release CI](https://github.com/jjanow/retrore/actions/runs/45683733253)
passed on Linux and Windows with Ghidra 12.2. The local suite passed (529 passed, 158 skipped), and
the installed CLI, Codex MCP, and Claude Code MCP returned the expected callee in a synthetic Ghidra
project. The Claude Code check used a scripted model response. No roadmap items are open. Resume
when a named reversing question has a reproducible blocker.
