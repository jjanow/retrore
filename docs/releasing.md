# Releasing retrore

1. Before the release commit, run the default suite (`.venv/bin/python -m pytest -q`, under a minute) and
   the Ghidra tests for the areas changed since the last release. Do not run the full Ghidra suite locally:
   release CI runs it on the exact wheel being published (REL-1, 2026-12-12). When a full local Ghidra run
   is needed anyway, run it in parallel: `pytest -q -n 8` (`pytest-xdist` is in the `.venv`; about 9 minutes
   instead of 25).
2. Bump `version` in `pyproject.toml` and the wheel name in the README's installation section. Write the
   release notes in `docs/release-notes/X.Y.Z.md`: what changed in user terms, how to upgrade, and where it
   was tested. Leave out the CI run link and the changelog link; the workflow adds both.
3. Commit, push, and start the release workflow by hand:
   `gh workflow run release-ci.yml --ref main -f publish=true`. Without `-f publish=true` it only tests.
   - `build` builds the wheel once and, when publishing, checks that the notes exist and the tag is new.
   - `linux` smoke-tests the installed wheel (`tools/smoke_test.py`) and runs the full suite with Ghidra in
     parallel: the only complete Ghidra integration run of a release.
   - `windows` runs the suite without Ghidra, the smoke test, and the worker and MCP tests with Ghidra.
   - `publish` runs only when both test jobs pass: it tags the tested commit `vX.Y.Z`, creates the release
     `retrore X.Y.Z` with the tested wheel, and sets the notes plus the run and changelog links.
4. Redeploy locally from the published wheel: `gh release download vX.Y.Z -p '*.whl' -D <dir>`, then
   `RETRORE_DEPLOY_WHEEL=<wheel> tools/deploy.sh`. Reconnect MCP clients (`/mcp`) to pick it up.

To smoke-test any installation by hand: `GHIDRA_HOME=... python3 -I tools/smoke_test.py retrore`
(about 20 seconds).
