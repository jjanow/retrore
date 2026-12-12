# Releasing retrore

1. Before the release commit, run the default suite (`.venv/bin/python -m pytest -q`, under a minute) and
   the Ghidra tests for the areas changed since the last release. Do not run the full Ghidra suite locally:
   release CI runs it on the exact wheel being published (REL-1, 2026-12-12). When a full local Ghidra run
   is needed anyway, run it in parallel: `pip install pytest-xdist`, then `pytest -q -n 8` (about 9 minutes
   instead of 25).
2. Bump `version` in `pyproject.toml` and the wheel name in the README's installation section. Write the
   release notes in `docs/release-notes/X.Y.Z.md`: what changed in user terms, how to upgrade, and where it
   was tested.
3. Commit, push, and start the release workflow by hand: `gh workflow run release-ci.yml --ref main`.
4. When it passes, tag the tested commit, create the release from the workflow's wheel artifact, and set
   the notes with the run link: `gh release create vX.Y.Z <wheel> --target <sha> --notes-file ...`.
5. Redeploy locally from the same wheel: `RETRORE_DEPLOY_WHEEL=<wheel> tools/deploy.sh`. Reconnect MCP
   clients (`/mcp`) to pick it up.
