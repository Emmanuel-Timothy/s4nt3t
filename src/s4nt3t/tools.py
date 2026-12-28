"""Finds, installs and runs the scanners."""

from __future__ import annotations

import os
import queue
import shutil
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path

from .db import home

PINNED = {
    "subfinder": ("v2.17.0", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder"),
    "httpx": ("v1.13.1", "github.com/projectdiscovery/httpx/cmd/httpx"),
    "katana": ("v1.9.0", "github.com/projectdiscovery/katana/cmd/katana"),
    "nuclei": ("v3.11.1", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei"),
}
TEMPLATES_URL = "https://github.com/projectdiscovery/nuclei-templates"
TEMPLATES_TAG = "v10.5.5"


class ToolError(RuntimeError):
    """A scanner is missing or failed."""


class Stopped(RuntimeError):
    """The person asked the scan to stop."""


def bin_dir() -> Path:
    return home() / "bin"


def templates_dir() -> Path:
    return Path(os.environ.get("S4NT3T_TEMPLATES") or home() / "nuclei-templates")


def version_of(path: str) -> str:
    """The version a scanner reports, or "" if this is some other program of that name."""
    try:
        done = subprocess.run(
            [path, "-version"], capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    for line in (done.stderr + done.stdout).splitlines():
        if "version:" in line.lower():
            return line.rsplit(":", 1)[1].strip()
    return ""


def find(name: str) -> str | None:
    """Python's httpx library installs a command of the same name, so check each match."""
    folders = [str(bin_dir()), *os.environ.get("PATH", "").split(os.pathsep)]
    for folder in folders:
        path = shutil.which(name, path=folder) if folder else None
        if path and version_of(path):
            return path
    return None


def require(name: str) -> str:
    path = find(name)
    if not path:
        raise ToolError(f"{name} is not installed. Run: s4nt3t setup")
    return path


def doctor() -> list[dict]:
    rows = []
    for name, (wanted, _) in PINNED.items():
        path = find(name)
        version = version_of(path) if path else ""
        if not path:
            note = "Missing. Run: s4nt3t setup"
        elif version != wanted:
            note = f"Found {version}, tested with {wanted}. Run: s4nt3t setup"
        else:
            note = f"{version} at {path}"
        rows.append({"name": name, "ok": bool(path), "note": note})
    folder = templates_dir()
    ok = (folder / "http").is_dir()
    note = str(folder) if ok else "Missing. Run: s4nt3t setup"
    rows.append({"name": "nuclei templates", "ok": ok, "note": note})
    return rows


def setup(say: Callable[[str], None]) -> None:
    for name in ("go", "git", "gcc"):
        if not shutil.which(name):
            raise ToolError(f"Setup needs {name}. Install it, then run setup again.")
    bin_dir().mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "GOBIN": str(bin_dir()), "GOTOOLCHAIN": "auto", "CGO_ENABLED": "1"}
    for name, (wanted, package) in PINNED.items():
        if version_of(str(bin_dir() / name)) == wanted:
            say(f"{name} {wanted} is already installed.")
            continue
        say(f"Installing {name} {wanted}. This can take a few minutes.")
        done = subprocess.run(["go", "install", f"{package}@{wanted}"], env=env)  # noqa: S607
        if done.returncode:
            raise ToolError(f"Installing {name} failed.")
    folder = home() / "nuclei-templates"
    if (folder / "http").is_dir():
        say("The nuclei templates are already installed.")
        return
    say(f"Downloading nuclei templates {TEMPLATES_TAG}.")
    partial = home() / "nuclei-templates.partial"
    shutil.rmtree(partial, ignore_errors=True)
    done = subprocess.run(
        ["git", "clone", "-q", "--depth", "1", "-c", "advice.detachedHead=false"]  # noqa: S607
        + ["--branch", TEMPLATES_TAG, TEMPLATES_URL, str(partial)]
    )
    if done.returncode:
        raise ToolError("Downloading the nuclei templates failed.")
    partial.rename(folder)


def _end(process: subprocess.Popen) -> None:
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            break
        try:
            process.wait(5)
            break
        except subprocess.TimeoutExpired:
            continue


def run(
    command: list[str],
    keep_going: Callable[[], None],
    timeout: float,
    direct: bool = False,
) -> Iterator[str]:
    """Yield a scanner's output lines. `keep_going` raises to end it.

    Unless `direct`, the environment's own proxy settings are removed, so the gateway given on
    the command line is the only route.
    """
    env = dict(os.environ)
    if not direct:
        env = {k: v for k, v in env.items() if not k.lower().endswith("_proxy")}
    process = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        env=env,
        start_new_session=True,
    )
    lines: queue.Queue[str | None] = queue.Queue()
    errors: list[str] = []

    def read_output() -> None:
        for line in process.stdout or ():
            lines.put(line.rstrip("\n"))
        lines.put(None)

    def read_errors() -> None:
        for line in process.stderr or ():
            errors.append(line.rstrip())
            del errors[:-20]

    readers = [threading.Thread(target=t, daemon=True) for t in (read_output, read_errors)]
    for reader in readers:
        reader.start()
    deadline = time.monotonic() + timeout
    try:
        while True:
            keep_going()
            if time.monotonic() > deadline:
                raise ToolError(f"{Path(command[0]).name} took longer than allowed.")
            try:
                line = lines.get(timeout=0.3)
            except queue.Empty:
                continue
            if line is None:
                break
            if line:
                yield line
        if process.wait(10):
            readers[1].join(2)
            last = errors[-1] if errors else f"exit code {process.returncode}"
            raise ToolError(f"{Path(command[0]).name} failed: {last}")
    finally:
        if process.poll() is None:
            _end(process)
