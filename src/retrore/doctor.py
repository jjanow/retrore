"""`retrore doctor`: is this installation ready, and does any running retrore use older code?

Each check is a record with a name, a status (ok, warn, error, or skipped), a short detail, and a fix
when the status is not ok. Only `error` makes the command fail.

Running servers are found through process records. `retrore mcp` and `retrore worker serve` write
`proc-PID.json` in the worker runtime directory when they start, with the identity of the code they
loaded: the installed version, the commit pip recorded for a git install, and the install time of the
package metadata. They remove it when they exit. A server is stale when the same installation now holds
a different version, commit, or install time. Servers started by retrore 1.2.0 or older write no record
and are not listed.

The release check sends one unauthenticated request to the GitHub API. retrore never downloads or
installs anything itself; the check only says how to upgrade.
"""

import atexit
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path
from typing import Callable

from . import ghidra, worker
from .errors import CONTRACT_VERSION, EXIT_FAILURE, EXIT_OK

STATUSES = ("ok", "warn", "error", "skipped")
REPOSITORY = "jjanow/retrore"
RELEASE_URL = f"https://api.github.com/repos/{REPOSITORY}/releases/latest"
RELEASES_PAGE = f"https://github.com/{REPOSITORY}/releases"
USER_AGENT = "retrore-doctor"
FETCH_TIMEOUT = 3.0  # seconds for the GitHub request
COMMAND_TIMEOUT = 10.0  # seconds for `java -version` and git
DEPLOY_DIR = Path("~/.local/share/retrore")  # tools/deploy.sh's default; RETRORE_DEPLOY_DIR overrides it
PYTHON_MINIMUM = (3, 12)
UNKNOWN = "0+unknown"  # the version when no retrore metadata is installed

Fetch = Callable[[str, float], object]
Run = Callable[[list[str]], str | None]


# Installed code identity.

def _metadata_dir(location: Path) -> Path | None:
    """The newest retrore dist-info directory in a site directory. Reinstalls replace it."""
    found = []
    try:
        for path in location.glob("retrore-*.dist-info"):
            with contextlib.suppress(OSError):  # pip may be replacing it right now
                if path.is_dir():
                    found.append((path.stat().st_mtime_ns, path))
    except OSError:
        return None
    return max(found)[1] if found else None


def _site() -> Path | None:
    try:
        return Path(distribution("retrore").locate_file("")).resolve()
    except (PackageNotFoundError, OSError, TypeError):
        return None


def installed_identity(location: Path | str | None = None) -> dict:
    """Read the identity of the retrore installed in a site directory from disk, not from this process's cache.

    location defaults to the site directory this process imported retrore's metadata from.
    """
    site = Path(location) if location is not None else _site()
    identity = {"version": UNKNOWN, "commit": None, "installed": None, "editable": False,
                "location": str(site) if site else None}
    metadata = _metadata_dir(site) if site else None
    if metadata is None:
        return identity
    try:
        for line in (metadata / "METADATA").read_text(encoding="utf-8").splitlines():
            if line.startswith("Version:"):
                identity["version"] = line.split(":", 1)[1].strip()
                break
            if not line:
                break
    except (OSError, UnicodeError):
        pass
    with contextlib.suppress(OSError, UnicodeError, ValueError, AttributeError):
        origin = json.loads((metadata / "direct_url.json").read_text(encoding="utf-8"))
        identity["commit"] = (origin.get("vcs_info") or {}).get("commit_id")
        identity["editable"] = bool((origin.get("dir_info") or {}).get("editable"))
    for name in ("RECORD", "METADATA"):
        with contextlib.suppress(OSError):
            identity["installed"] = (metadata / name).stat().st_mtime_ns
            break
    return identity


def stale(running: dict, installed: dict) -> bool | None:
    """Whether code started from `running` is older than `installed`.

    None when they are different installations, or nothing readable is installed, as while pip reinstalls."""
    if running.get("location") != installed.get("location") or installed.get("version") == UNKNOWN:
        return None
    if running.get("version") != installed.get("version"):
        return True
    if running.get("commit") and installed.get("commit"):
        return running["commit"] != installed["commit"]
    if running.get("installed") is not None and installed.get("installed") is not None:
        return running["installed"] != installed["installed"]
    return False


def describe(identity: dict) -> str:
    commit = identity.get("commit")
    return identity.get("version", "0+unknown") + (f" ({commit[:7]})" if commit else "")


# Process records.

def _record_path(pid: int) -> Path:
    return worker.runtime_dir() / f"proc-{pid}.json"


def register(kind: str, project: Path | None = None, identity: dict | None = None) -> Callable[[], None]:
    """Write this process's record and return the function that removes it. Never raises."""
    record = {"pid": os.getpid(), "kind": kind, "project": str(project) if project else None,
              "started": round(time.time(), 3), **(identity or installed_identity())}
    try:
        path = _record_path(os.getpid())
        _prune(path.parent)
        worker._write_private(path, json.dumps(record))
    except (OSError, ghidra.GhidraError):
        return lambda: None

    def remove() -> None:
        with contextlib.suppress(OSError):
            current = json.loads(path.read_text(encoding="utf-8"))
            if current.get("started") == record["started"]:
                path.unlink()
    return remove


@contextlib.contextmanager
def process_record(kind: str, project: Path | None = None):
    """Keep this process's record while the block runs, and until exit if the block is left by an exception."""
    remove = register(kind, project)
    atexit.register(remove)
    try:
        yield
    finally:
        remove()
        atexit.unregister(remove)


def _prune(directory: Path) -> None:
    """Remove records that exited processes, such as crashed servers, left behind."""
    for path in directory.glob("proc-*.json"):
        pid = path.stem.removeprefix("proc-")
        if pid.isdigit() and int(pid) != os.getpid() and not worker._process_alive(int(pid)):
            with contextlib.suppress(OSError):
                path.unlink()


def running_processes(directory: Path | None = None) -> list[dict]:
    """The records of retrore servers that still run. Records of exited processes are skipped."""
    try:
        directory = directory or worker.runtime_dir()
    except (OSError, ghidra.GhidraError):
        return []
    records = []
    for path in sorted(directory.glob("proc-*.json")):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError):
            continue
        pid = record.get("pid") if isinstance(record, dict) else None
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0 or not worker._process_alive(pid):
            continue
        records.append(record)
    return records


# Checks.

def _check(name: str, status: str, detail: str, fix: str | None = None, **extra: object) -> dict:
    record = {"name": name, "status": status, "detail": detail}
    if status not in ("ok", "skipped") and fix:
        record["fix"] = fix
    record.update(extra)
    return record


def _run(command: list[str]) -> str | None:
    """Run a short command and return its combined output, or None if it could not run or failed."""
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=COMMAND_TIMEOUT,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return (done.stdout + done.stderr) if done.returncode == 0 else None


def _version_tuple(text: str) -> tuple[int, ...] | None:
    match = re.match(r"v?(\d+(?:\.\d+)*)", text.strip())
    return tuple(int(part) for part in match.group(1).split(".")) if match else None


def _compare(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    left, right = left + (0,) * (width - len(left)), right + (0,) * (width - len(right))
    return (left > right) - (left < right)


_OPERATORS = {
    ">=": lambda c: c >= 0, "<=": lambda c: c <= 0, ">": lambda c: c > 0, "<": lambda c: c < 0,
    "==": lambda c: c == 0, "!=": lambda c: c != 0, "~=": lambda c: c >= 0,
}


def _satisfies(installed: str, specifiers: str) -> bool:
    version = _version_tuple(installed)
    if version is None:
        return True  # Not a plain release number; leave it to pip.
    for specifier in filter(None, (part.strip() for part in specifiers.split(","))):
        match = re.match(r"(~=|==|!=|>=|<=|>|<)\s*(\S+)", specifier)
        bound = _version_tuple(match.group(2)) if match else None
        if bound is None or match.group(2).endswith("*"):
            continue
        if not _OPERATORS[match.group(1)](_compare(version, bound)):
            return False
    return True


def check_python() -> dict:
    current = ".".join(map(str, sys.version_info[:3]))
    if sys.version_info[:2] < PYTHON_MINIMUM:
        return _check("python", "error", f"Python {current} at {sys.executable}; retrore needs 3.12 or newer",
                      "install retrore in a Python 3.12 or newer virtual environment")
    return _check("python", "ok", f"Python {current} at {sys.executable}")


def check_dependencies(requirements: list[str] | None = None,
                       lookup: Callable[[str], str] | None = None) -> dict:
    if requirements is None:
        try:
            requirements = distribution("retrore").requires or []
        except PackageNotFoundError:
            return _check("dependencies", "warn", "retrore's package metadata is missing, so its dependencies "
                          "cannot be listed", "install retrore with pip, from a release wheel or the checkout")
    lookup = lookup or (lambda name: distribution(name).version)
    found, missing, mismatched, needed = [], [], [], []
    for requirement in requirements:
        match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^]]*\])?\s*\(?([^;)]*)\)?\s*(;.*)?$", requirement)
        if not match or match.group(3):
            continue  # Unparsable, or conditional on an extra or environment marker.
        name, specifiers = match.group(1), match.group(2).strip()
        try:
            version = lookup(name)
        except PackageNotFoundError:
            missing.append(f"{name}{specifiers}")
            needed.append(f"{name}{specifiers}")
            continue
        found.append(f"{name} {version}")
        if specifiers and not _satisfies(version, specifiers):
            mismatched.append(f"{name} {version} (needs {specifiers})")
            needed.append(f"{name}{specifiers}")
    install = f"{sys.executable} -m pip install " + " ".join(f"'{item}'" for item in needed)
    if missing:
        return _check("dependencies", "error", "missing " + ", ".join(missing), install)
    if mismatched:
        return _check("dependencies", "warn", "unsupported " + ", ".join(mismatched), install)
    return _check("dependencies", "ok", ", ".join(found) or "none required")


def _properties(path: Path) -> dict:
    values = {}
    with contextlib.suppress(OSError, UnicodeError):
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    return values


def check_ghidra() -> tuple[dict, dict]:
    """Check GHIDRA_HOME. Returns the check and Ghidra's application properties."""
    try:
        launcher = ghidra._headless()
    except ghidra.GhidraError as error:
        return _check("ghidra", "error", str(error).split(". ")[0],
                      "install Ghidra and set GHIDRA_HOME to the directory that contains support/analyzeHeadless; "
                      "file inspection and export work without it"), {}
    home = launcher.parent.parent
    properties = _properties(home / "Ghidra" / "application.properties")
    version = properties.get("application.version")
    return _check("ghidra", "ok", f"Ghidra {version or '(unknown version)'} at {home}"), properties


def _java_major(output: str) -> int | None:
    match = re.search(r'version "(\d+)(?:\.(\d+))?', output)
    if not match:
        return None
    major = int(match.group(1))
    return int(match.group(2) or 0) if major == 1 else major


def check_java(properties: dict, run: Run | None = None) -> dict:
    run = run or _run
    minimum = properties.get("application.java.min")
    needed = int(minimum) if minimum and minimum.isdigit() else None
    install = f"install JDK {needed} or newer" if needed else "install a JDK supported by your Ghidra"
    java_home = os.environ.get("JAVA_HOME")
    executable = "java.exe" if os.name == "nt" else "java"
    if java_home:
        java = Path(java_home).expanduser() / "bin" / executable
        if not java.is_file():
            return _check("java", "error", f"JAVA_HOME is {java_home}, which has no bin/{executable}",
                          f"set JAVA_HOME to a JDK directory, or unset it; {install}")
        source = "JAVA_HOME"
    else:
        located = shutil.which("java")
        if not located:
            return _check("java", "warn", "no JAVA_HOME and no java on PATH; Ghidra's launcher may still find "
                          "a JDK it used before", f"{install} and set JAVA_HOME to it")
        java, source = Path(located), "PATH"
    output = run([str(java), "-version"])
    major = _java_major(output) if output else None
    if major is None:
        return _check("java", "warn", f"{java} (from {source}) did not report a version",
                      f"check that {java} runs, or {install} and set JAVA_HOME to it")
    if needed and major < needed:
        return _check("java", "error", f"Java {major} at {java} (from {source}); Ghidra needs {needed} or newer",
                      f"{install} and set JAVA_HOME to it")
    return _check("java", "ok", f"Java {major} at {java} (from {source})")


def _deploy_dir(deploy_dir: Path | None) -> Path:
    if deploy_dir is not None:
        return Path(deploy_dir)
    configured = os.environ.get("RETRORE_DEPLOY_DIR")
    return Path(configured) if configured else DEPLOY_DIR.expanduser()


def _checkout(repo: Path | None, run: Run) -> Path | None:
    """The top of the retrore git checkout at repo (default: the working directory), or None."""
    output = run(["git", "-C", str(repo or Path.cwd()), "rev-parse", "--show-toplevel"])
    if not output:
        return None
    top = Path(output.strip())
    if not (top / "tools" / "deploy.sh").is_file():
        return None
    with contextlib.suppress(OSError, UnicodeError):
        if re.search(r'^name\s*=\s*"retrore"', (top / "pyproject.toml").read_text(encoding="utf-8"), re.M):
            return top
    return None


def check_deployment(repo: Path | None = None, deploy_dir: Path | None = None, run: Run | None = None) -> dict:
    """Compare the commit tools/deploy.sh last installed with the branch it deploys."""
    run = run or _run
    directory = _deploy_dir(deploy_dir)
    try:
        deployed = (directory / "COMMIT").read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return _check("deployment", "skipped", f"no tools/deploy.sh deployment at {directory}")
    branch = os.environ.get("RETRORE_DEPLOY_BRANCH") or "main"
    top = _checkout(repo, run)
    if top is None:
        return _check("deployment", "skipped", f"{deployed[:7]} deployed at {directory}; run doctor in the retrore "
                      f"checkout or pass --repo to compare it with {branch}")
    output = run(["git", "-C", str(top), "rev-parse", "--verify", f"{branch}^{{commit}}"])
    if not output:
        return _check("deployment", "skipped", f"{deployed[:7]} deployed at {directory}; {top} has no {branch} "
                      "branch")
    head = output.strip()
    if head == deployed:
        return _check("deployment", "ok", f"{deployed[:7]} deployed at {directory} matches {branch}")
    return _check("deployment", "warn", f"{deployed[:7]} deployed at {directory}, but {branch} is at {head[:7]}",
                  f"run {top / 'tools' / 'deploy.sh'} (the git hooks from `tools/deploy.sh --hooks` do this when "
                  f"{branch} moves in the checkout), then reconnect MCP clients")


def check_processes(installed: dict, records: list[dict] | None = None) -> list[dict]:
    """One check for MCP servers and one for worker daemons."""
    records = running_processes() if records is None else records
    checks = []
    others: dict[str, dict] = {}  # identities of other installations that records name
    for kind, name in (("mcp", "mcp servers"), ("worker", "workers")):
        rows, old = [], []
        for record in records:
            if record.get("kind") != kind:
                continue
            location = record.get("location")
            target = installed
            if location and location != installed.get("location"):
                target = others.setdefault(location, installed_identity(location))
            verdict = stale(record, target)
            row = {"pid": record["pid"], "version": describe(record), "started": record.get("started"),
                   "project": record.get("project"), "location": record.get("location"),
                   "stale": bool(verdict), "current": record["pid"] == os.getpid()}
            rows.append(row)
            if verdict:
                old.append(row)
        if not rows:
            checks.append(_check(name, "ok", "none running", processes=[]))
            continue
        other = sum(1 for record in rows if record["location"] != installed.get("location"))
        summary = f"{len(rows)} running" + (f", {other} from another installation" if other else "")
        if not old:
            checks.append(_check(name, "ok", summary + ", all on the installed code", processes=rows))
            continue
        listed = ", ".join(f"{row['pid']}{' (this server)' if row['current'] else ''} on {row['version']}"
                           for row in old)
        detail = f"{summary}; {len(old)} started from older code than is now installed: {listed}"
        if kind == "mcp":
            fix = "reconnect each MCP client so it starts a new server (/mcp in Claude Code)"
        else:
            fix = "; ".join(f"retrore worker stop --project {row['project']}" for row in old)
            fix += " (the next query starts a worker on the installed code)"
        checks.append(_check(name, "warn", detail, fix, processes=rows))
    return checks


def _fetch(url: str, timeout: float) -> object:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read(1 << 20).decode("utf-8"))


def upgrade_steps(version: str) -> str:
    wheel = f"retrore-{version}-py3-none-any.whl"
    return (f"download {wheel} from {RELEASES_PAGE}/tag/v{version} and run `{sys.executable} -m pip install "
            f"./{wheel}`, then reconnect MCP clients; a deployment from a checkout updates with git pull and "
            "tools/deploy.sh instead")


def check_release(installed: dict, *, offline: bool = False, fetch: Fetch | None = None) -> dict:
    if offline:
        return _check("release", "skipped", "offline; the latest release was not checked")
    try:
        reply = (fetch or _fetch)(RELEASE_URL, FETCH_TIMEOUT)
        tag = reply.get("tag_name") if isinstance(reply, dict) else None
    except Exception as error:  # noqa: BLE001 - any failure of the request is reported, not raised.
        reason = getattr(error, "reason", None) or error
        return _check("release", "warn", f"could not read the latest release from GitHub: {reason}",
                      f"check the network, or see {RELEASES_PAGE}; --offline skips this check")
    latest = _version_tuple(tag) if isinstance(tag, str) else None
    if latest is None:
        return _check("release", "warn", f"GitHub reported no usable release tag ({tag!r})",
                      f"see {RELEASES_PAGE}")
    current = _version_tuple(installed.get("version", ""))
    latest_text = ".".join(map(str, latest))
    if current is None or installed.get("version") == "0+unknown":
        return _check("release", "warn", f"latest release {latest_text}; the installed version is unknown",
                      upgrade_steps(latest_text), latest=latest_text)
    order = _compare(current, latest)
    if order < 0:
        return _check("release", "warn", f"{latest_text} is available; {installed['version']} is installed",
                      upgrade_steps(latest_text), latest=latest_text)
    if order == 0:
        return _check("release", "ok", f"{installed['version']} is the latest release", latest=latest_text)
    return _check("release", "ok", f"{installed['version']} is newer than the latest release {latest_text}",
                  latest=latest_text)


# The report.

def summarize(checks: list[dict]) -> dict:
    counts = {status: sum(1 for check in checks if check["status"] == status) for status in STATUSES}
    worst = "error" if counts["error"] else "warn" if counts["warn"] else "ok"
    return {"status": worst, **counts}


def diagnose(*, offline: bool = False, repo: Path | None = None, deploy_dir: Path | None = None,
             fetch: Fetch | None = None, run: Run | None = None, records: list[dict] | None = None,
             installed: dict | None = None) -> dict:
    """Run every check and return the report."""
    installed = installed or installed_identity()
    ghidra_check, properties = check_ghidra()
    checks = [
        check_python(), check_dependencies(), ghidra_check, check_java(properties, run),
        check_deployment(repo, deploy_dir, run), *check_processes(installed, records),
        check_release(installed, offline=offline, fetch=fetch),
    ]
    return {"contract": CONTRACT_VERSION,
            "installed": {"version": installed.get("version"), "commit": installed.get("commit"),
                          "location": installed.get("location")},
            "checks": checks, "summary": summarize(checks)}


def exit_status(report: dict) -> int:
    return EXIT_FAILURE if report["summary"]["status"] == "error" else EXIT_OK


def format_text(report: dict) -> str:
    lines = []
    for check in report["checks"]:
        line = f"{check['status']:<7} {check['name']}: {check['detail']}"
        if check.get("fix"):
            line += f". Fix: {check['fix']}"
        lines.append(line)
    return "\n".join(lines)


# The MCP server's note.

class UpdateWatch:
    """Notice, at most every `interval` seconds, that the installation now holds newer code than this process."""

    def __init__(self, running: dict | None = None, interval: float = 10.0,
                 read: Callable[[str | None], dict] | None = None) -> None:
        self.running = running or installed_identity()
        self.interval = interval
        self._read = read or installed_identity
        self._checked = time.monotonic()
        self._noted: dict | None = None
        self._guard = threading.Lock()

    def note(self) -> str | None:
        """A one-time sentence when a newer install is found; None otherwise and on later calls."""
        with self._guard:
            now = time.monotonic()
            if now - self._checked < self.interval or self.running.get("location") is None:
                return None
            self._checked = now
            try:
                installed = self._read(self.running["location"])
            except Exception:  # noqa: BLE001 - the note must never fail a tool call.
                return None
            if not stale(self.running, installed) or installed == self._noted:
                return None
            self._noted = installed
        return (f"retrore {describe(installed)} is installed, but this MCP server still runs "
                f"{describe(self.running)}. Reconnect the MCP client (/mcp in Claude Code) to use it.")
