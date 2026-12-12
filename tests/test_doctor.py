"""`retrore doctor`: installation checks, stale server detection, the release check, and the MCP note."""

import io
import json
import os
import subprocess
import sys
import urllib.error
from pathlib import Path

import pytest

from retrore import doctor, mcp
from retrore.cli import main
from test_adapter import _errors, _valid
from retrore.schema import query_schema

COMMIT_A = "a" * 40
COMMIT_B = "b" * 40


def _site(root: Path, version: str = "1.2.0", commit: str | None = COMMIT_A) -> Path:
    """A fake site-packages directory holding retrore's dist-info."""
    metadata = root / f"retrore-{version}.dist-info"
    metadata.mkdir(parents=True, exist_ok=True)
    (metadata / "METADATA").write_text(f"Metadata-Version: 2.1\nName: retrore\nVersion: {version}\n\nREADME\n")
    (metadata / "RECORD").write_text("retrore/__init__.py,,\n")
    if commit:
        (metadata / "direct_url.json").write_text(json.dumps(
            {"url": "file:///src/retrore", "vcs_info": {"vcs": "git", "commit_id": commit}}))
    return root


def _identity(version: str = "1.2.0", commit: str | None = COMMIT_A, location: str = "/site",
              installed: int | None = 1) -> dict:
    return {"version": version, "commit": commit, "installed": installed, "editable": False, "location": location}


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    """Synthetic GHIDRA_HOME, JAVA_HOME, deployment directory, and working directory."""
    ghidra = tmp_path / "ghidra"
    (ghidra / "support").mkdir(parents=True)
    launcher = ghidra / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
    launcher.write_text("")
    (ghidra / "Ghidra").mkdir()
    (ghidra / "Ghidra" / "application.properties").write_text(
        "application.name=Ghidra\napplication.version=12.2\napplication.java.min=21\n")
    java = tmp_path / "jdk"
    (java / "bin").mkdir(parents=True)
    (java / "bin" / ("java.exe" if os.name == "nt" else "java")).write_text("")
    monkeypatch.setenv("GHIDRA_HOME", str(ghidra))
    monkeypatch.setenv("JAVA_HOME", str(java))
    monkeypatch.setenv("RETRORE_DEPLOY_DIR", str(tmp_path / "deploy"))
    monkeypatch.delenv("RETRORE_DEPLOY_BRANCH", raising=False)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _runner(java: str = 'openjdk version "25.0.1" 2026-10-21', git: dict | None = None):
    git = git or {}

    def run(command: list[str]) -> str | None:
        if command[0] == "git":
            return git.get(command[-1] if command[-1] != "--show-toplevel" else "top")
        return java
    return run


def _by_name(report: dict) -> dict:
    return {check["name"]: check for check in report["checks"]}


# Identity and staleness.

def test_installed_identity_reads_the_disk_each_time(tmp_path):
    site = _site(tmp_path / "site")
    first = doctor.installed_identity(site)
    assert first["version"] == "1.2.0" and first["commit"] == COMMIT_A and first["location"] == str(site)
    assert doctor.stale(first, doctor.installed_identity(site)) is False
    # A redeploy of another commit with the same version number.
    _site(site, commit=COMMIT_B)
    assert doctor.stale(first, doctor.installed_identity(site)) is True
    # A release wheel with a new version replaces the dist-info directory.
    (site / "retrore-1.2.0.dist-info" / "METADATA").unlink()
    second = doctor.installed_identity(_site(site, "1.3.0", commit=None))
    assert second["version"] == "1.3.0" and second["commit"] is None
    assert doctor.installed_identity(tmp_path / "empty")["version"] == "0+unknown"


def test_stale_compares_version_commit_then_install_time():
    base = _identity()
    assert doctor.stale(base, _identity(location="/other")) is None
    assert doctor.stale(base, _identity(version="1.3.0")) is True
    assert doctor.stale(base, _identity(commit=COMMIT_B)) is True
    assert doctor.stale(base, _identity(installed=2)) is False  # same commit reinstalled
    assert doctor.stale(_identity(commit=None), _identity(commit=None, installed=2)) is True
    assert doctor.stale(_identity(commit=None), _identity(commit=None)) is False


# Process records.

def _record(directory: Path, pid: int, kind: str, identity: dict, project: str | None = None) -> None:
    (directory / f"proc-{pid}.json").write_text(json.dumps(
        {"pid": pid, "kind": kind, "project": project, "started": 1.0, **identity}))


def _dead_pid() -> int:
    process = subprocess.Popen([sys.executable, "-c", "pass"])
    process.wait()
    return process.pid


def test_register_writes_and_removes_this_process_record():
    directory = Path(os.environ["RETRORE_WORKER_DIR"])
    _record(directory, _dead_pid(), "mcp", _identity())
    remove = doctor.register("worker", Path("/projects/game"), _identity())
    records = doctor.running_processes()
    assert [(record["pid"], record["kind"], record["project"]) for record in records] == [
        (os.getpid(), "worker", str(Path("/projects/game")))]
    assert sorted(path.name for path in directory.glob("proc-*.json")) == [f"proc-{os.getpid()}.json"]
    remove()
    assert doctor.running_processes() == []


def test_stale_worker_and_mcp_records_get_fixes():
    directory = Path(os.environ["RETRORE_WORKER_DIR"])
    installed = _identity(commit=COMMIT_B)
    _record(directory, os.getpid(), "worker", _identity(), project="/projects/game")
    _record(directory, os.getppid(), "mcp", _identity(version="1.1.0", commit=None))
    _record(directory, _dead_pid(), "mcp", _identity(version="1.0.0"))
    (directory / "proc-junk.json").write_text("not json")
    mcp_check, workers = doctor.check_processes(installed)
    assert mcp_check["status"] == "warn" and f"{os.getppid()} on 1.1.0" in mcp_check["detail"]
    assert "/mcp" in mcp_check["fix"] and len(mcp_check["processes"]) == 1
    assert workers["status"] == "warn" and "retrore worker stop --project /projects/game" in workers["fix"]
    assert workers["processes"][0]["current"] is True and workers["processes"][0]["version"] == "1.2.0 (aaaaaaa)"

    current = doctor.check_processes(_identity())
    assert current[1]["status"] == "ok" and "all on the installed code" in current[1]["detail"]
    other = doctor.check_processes(_identity(location="/elsewhere"))
    assert other[0]["status"] == "ok" and "1 from another installation" in other[0]["detail"]


def test_records_of_another_installation_are_judged_against_it(tmp_path):
    deployed = _site(tmp_path / "deployed", commit=COMMIT_B)
    running = doctor.installed_identity(deployed)
    _site(deployed, commit=COMMIT_A)  # redeployed after the server started
    records = [{"pid": os.getppid(), "kind": "mcp", "started": 1.0, **running}]
    mcp_check, _ = doctor.check_processes(_identity(location="/checkout-venv"), records)
    assert mcp_check["status"] == "warn" and "1 from another installation" in mcp_check["detail"]
    assert mcp_check["processes"][0]["stale"] is True
    assert doctor.check_processes(running, records=[]) == [
        {"name": "mcp servers", "status": "ok", "detail": "none running", "processes": []},
        {"name": "workers", "status": "ok", "detail": "none running", "processes": []},
    ]


# The release check.

def test_release_check_with_stubbed_responses():
    installed = _identity()
    seen = []

    def reply(tag):
        def fetch(url, timeout):
            seen.append((url, timeout))
            return {"tag_name": tag}
        return fetch

    newer = doctor.check_release(installed, fetch=reply("v1.10.0"))
    assert newer["status"] == "warn" and newer["latest"] == "1.10.0"
    assert "1.10.0 is available; 1.2.0 is installed" in newer["detail"]
    assert "releases/tag/v1.10.0" in newer["fix"] and "pip install ./retrore-1.10.0-py3-none-any.whl" in newer["fix"]
    assert seen == [(doctor.RELEASE_URL, doctor.FETCH_TIMEOUT)]

    same = doctor.check_release(installed, fetch=reply("v1.2.0"))
    assert same == {"name": "release", "status": "ok", "detail": "1.2.0 is the latest release", "latest": "1.2.0"}
    assert doctor.check_release(_identity(version="1.3.0"), fetch=reply("v1.2.0"))["status"] == "ok"

    def unreachable(url, timeout):
        raise urllib.error.URLError("timed out")
    failed = doctor.check_release(installed, fetch=unreachable)
    assert failed["status"] == "warn" and "timed out" in failed["detail"] and "--offline" in failed["fix"]
    assert doctor.check_release(installed, fetch=reply(None))["status"] == "warn"
    assert doctor.check_release(installed, offline=True, fetch=unreachable)["status"] == "skipped"


def test_release_request_sends_a_generic_user_agent(monkeypatch):
    sent = {}

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def urlopen(request, timeout):
        sent.update(headers=dict(request.header_items()), timeout=timeout, url=request.full_url)
        return Response(b'{"tag_name": "v1.2.0"}')

    monkeypatch.setattr(doctor.urllib.request, "urlopen", urlopen)
    assert doctor.check_release(_identity())["status"] == "ok"
    assert sent["headers"]["User-agent"] == "retrore-doctor" and sent["timeout"] == doctor.FETCH_TIMEOUT
    assert sent["url"] == "https://api.github.com/repos/jjanow/retrore/releases/latest"


# Environment checks.

def test_ghidra_and_java_checks(isolated, monkeypatch):
    ghidra_check, properties = doctor.check_ghidra()
    assert ghidra_check["status"] == "ok" and "Ghidra 12.2" in ghidra_check["detail"]
    assert doctor.check_java(properties, _runner())["detail"].startswith("Java 25 at ")
    old = doctor.check_java(properties, _runner('java version "1.8.0_402"'))
    assert old["status"] == "error" and "Ghidra needs 21" in old["detail"] and "JDK 21" in old["fix"]
    assert doctor.check_java(properties, _runner(None))["status"] == "warn"

    monkeypatch.setenv("JAVA_HOME", str(isolated / "nowhere"))
    assert doctor.check_java(properties, _runner())["status"] == "error"
    monkeypatch.delenv("JAVA_HOME")
    monkeypatch.setenv("PATH", str(isolated / "empty-path"))
    missing_java = doctor.check_java(properties, _runner())
    assert missing_java["status"] == "warn" and "JAVA_HOME" in missing_java["fix"]

    monkeypatch.setenv("GHIDRA_HOME", str(isolated / "no-ghidra"))
    missing, properties = doctor.check_ghidra()
    assert missing["status"] == "warn" and "GHIDRA_HOME" in missing["fix"] and properties == {}


def test_dependency_check():
    versions = {"capstone": "5.0.9", "unicorn": "3.0.0"}

    def lookup(name):
        if name not in versions:
            raise doctor.PackageNotFoundError(name)
        return versions[name]
    assert doctor.check_dependencies(["capstone<6,>=5"], lookup)["status"] == "ok"
    mismatch = doctor.check_dependencies(["capstone<6,>=5", "unicorn<3,>=2.1", 'pytest; extra == "test"'], lookup)
    assert mismatch["status"] == "warn" and "unicorn 3.0.0 (needs <3,>=2.1)" in mismatch["detail"]
    assert "'unicorn<3,>=2.1'" in mismatch["fix"]
    missing = doctor.check_dependencies(["py65<2,>=1.2"], lookup)
    assert missing["status"] == "error" and missing["detail"] == "missing py65<2,>=1.2"
    assert doctor.check_dependencies()["status"] in ("ok", "warn")  # the real installation


def test_deployment_check(isolated):
    assert doctor.check_deployment(run=_runner())["status"] == "skipped"
    deploy = isolated / "deploy"
    deploy.mkdir()
    (deploy / "COMMIT").write_text(COMMIT_A + "\n")
    checkout = isolated / "checkout"
    (checkout / "tools").mkdir(parents=True)
    (checkout / "tools" / "deploy.sh").write_text("")
    (checkout / "pyproject.toml").write_text('[project]\nname = "retrore"\n')

    outside = doctor.check_deployment(run=_runner())
    assert outside["status"] == "skipped" and "--repo" in outside["detail"]
    current = doctor.check_deployment(run=_runner(git={"top": str(checkout), "main^{commit}": COMMIT_A}))
    assert current["status"] == "ok" and "matches main" in current["detail"]
    behind = doctor.check_deployment(run=_runner(git={"top": str(checkout), "main^{commit}": COMMIT_B}))
    assert behind["status"] == "warn" and "main is at bbbbbbb" in behind["detail"]
    assert str(checkout / "tools" / "deploy.sh") in behind["fix"]

    (checkout / "pyproject.toml").write_text('[project]\nname = "other"\n')
    assert doctor.check_deployment(run=_runner(git={"top": str(checkout)}))["status"] == "skipped"


# The command, the schema, and the MCP server.

def test_doctor_command_json_and_text(isolated, monkeypatch, capsys):
    monkeypatch.setattr(doctor, "_run", _runner())
    monkeypatch.setattr(doctor, "_fetch", lambda url, timeout: pytest.fail("--offline must not fetch"))
    assert main(["doctor", "--offline", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    document = query_schema()
    assert _valid(report, "doctor_report"), _errors(document["$defs"]["doctor_report"], report, document)
    checks = _by_name(report)
    assert list(checks) == ["python", "dependencies", "ghidra", "java", "deployment", "mcp servers", "workers",
                            "release"]
    assert checks["release"]["status"] == "skipped" and checks["deployment"]["status"] == "skipped"
    assert report["summary"]["error"] == 0 and report["summary"]["skipped"] == 2

    # A missing Ghidra is a warning: file inspection and export work without it.
    monkeypatch.setenv("GHIDRA_HOME", str(isolated / "no-ghidra"))
    assert main(["doctor", "--offline"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == len(checks) and lines[2].startswith("warn    ghidra: ") and ". Fix: " in lines[2]
    monkeypatch.setenv("JAVA_HOME", str(isolated / "no-jdk"))
    assert main(["doctor", "--offline"]) == 1
    assert capsys.readouterr().out.splitlines()[3].startswith("error   java: ")


def test_update_watch_notes_once():
    running = _identity()
    on_disk = [running]
    watch = doctor.UpdateWatch(running, interval=0, read=lambda location: on_disk[0])
    assert watch.note() is None
    on_disk[0] = _identity(commit=COMMIT_B)
    note = watch.note()
    assert "1.2.0 (bbbbbbb) is installed" in note and "still runs 1.2.0 (aaaaaaa)" in note and "/mcp" in note
    assert watch.note() is None
    # While pip reinstalls, the metadata is missing or unreadable: no note, and no failed tool call.
    on_disk[0] = _identity(version=doctor.UNKNOWN, commit=None, installed=None)
    assert watch.note() is None

    def vanished(location):
        raise FileNotFoundError(location)
    reading = watch._read
    watch._read = vanished
    assert watch.note() is None
    watch._read = reading
    on_disk[0] = _identity(version="1.3.0")
    assert "1.3.0 (aaaaaaa) is installed" in watch.note()


def test_identity_of_a_missing_site_is_unknown_and_never_stale(tmp_path):
    missing = doctor.installed_identity(tmp_path / "gone")
    assert missing["version"] == doctor.UNKNOWN
    assert doctor.stale(_identity(location=str(tmp_path / "gone")), missing) is None


def test_mcp_doctor_tool_and_update_note(isolated, monkeypatch):
    monkeypatch.setattr(doctor, "_run", _runner())
    monkeypatch.setattr(doctor, "_fetch", lambda url, timeout: {"tag_name": "v99.0.0"})
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "doctor", "arguments": {}}}
    stdin = io.BytesIO((json.dumps({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                                    "params": {"protocolVersion": "2025-11-25"}}) + "\n"
                        + json.dumps(message) + "\n").encode())
    stdout = io.StringIO()
    assert mcp.serve(stdin, stdout, use_worker=False) == 0
    result = json.loads(stdout.getvalue().splitlines()[1])["result"]
    assert result["isError"] is False and json.loads(result["content"][0]["text"]) == result["structuredContent"]
    checks = _by_name(result["structuredContent"])
    assert checks["release"]["status"] == "skipped"  # offline by default
    servers = checks["mcp servers"]["processes"]
    assert [(row["pid"], row["current"], row["stale"]) for row in servers] == [(os.getpid(), True, False)]
    assert doctor.running_processes() == []  # removed when the server stopped

    online = mcp.call_tool("doctor", {"offline": False})
    assert _by_name(online["structuredContent"])["release"]["latest"] == "99.0.0"
    for arguments in ({"offline": "no"}, {"verbose": True}, {"repo": ""}):
        assert mcp.call_tool("doctor", arguments)["structuredContent"]["error"]["code"] == "invalid_request"

    server = mcp.Server()
    server.updates = doctor.UpdateWatch(_identity(), interval=0, read=lambda location: _identity(version="1.3.0"))
    server.legacy_version = "2025-11-25"
    first = server.handle({**message, "params": {"name": "doctor", "arguments": {}}})["result"]
    assert len(first["content"]) == 2 and "Reconnect the MCP client" in first["content"][1]["text"]
    second = server.handle({**message, "id": 2})["result"]
    assert len(second["content"]) == 1
