"""Shared cross-platform utilities: path expansion, subpath exclusions, hashing, subprocesses."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import platform
import re
import subprocess
from pathlib import Path, PurePosixPath

from .catalog import CATALOG_BY_ID, item_paths_for_os


def get_sys_key() -> str:
    sys_name = platform.system().lower()
    if sys_name in ("windows", "darwin", "linux"):
        return sys_name
    return "linux"


def expand_src(raw: str) -> Path:
    return Path(os.path.expanduser(os.path.expandvars(raw)))


def expand_dst(raw: str, entry_id: str | None = None, sys_key: str | None = None) -> Path:
    target_os = sys_key or get_sys_key()
    if entry_id and entry_id in CATALOG_BY_ID:
        native_paths = item_paths_for_os(CATALOG_BY_ID[entry_id], target_os)
        if len(native_paths) == 1:
            return expand_src(native_paths[0])

    expanded = raw
    if target_os == "windows":
        expanded = os.path.expandvars(expanded)
        if expanded.startswith("~/"):
            expanded = str(Path.home() / expanded[2:])
        elif expanded == "~":
            expanded = str(Path.home())
    else:
        home = str(Path.home())
        expanded = expanded.replace("%USERPROFILE%", home)
        if target_os == "darwin":
            expanded = expanded.replace("%APPDATA%", f"{home}/Library/Application Support")
            expanded = expanded.replace("%LOCALAPPDATA%", f"{home}/Library/Application Support")
        else:
            expanded = expanded.replace("%APPDATA%", f"{home}/.config")
            expanded = expanded.replace("%LOCALAPPDATA%", f"{home}/.local/share")
        expanded = os.path.expanduser(expanded.replace("\\", "/"))
    return Path(expanded)


def is_excluded(rel_path: str, patterns: list[str] | tuple[str, ...]) -> bool:
    """Matches filename, individual path segments, and nested subpaths like `.git/objects`."""
    norm = rel_path.replace("\\", "/").strip("/")
    if not norm:
        return False
    parts = PurePosixPath(norm).parts
    name = parts[-1]
    for raw_pat in patterns:
        pat = raw_pat.replace("\\", "/").strip("/")
        if not pat:
            continue
        if "/" in pat:
            # Nested subpath match: exact, prefix, suffix, or segment window
            if (
                fnmatch.fnmatch(norm, pat)
                or fnmatch.fnmatch(norm, f"{pat}/*")
                or fnmatch.fnmatch(norm, f"*/{pat}")
                or fnmatch.fnmatch(norm, f"*/{pat}/*")
            ):
                return True
        else:
            if fnmatch.fnmatch(name, pat) or any(fnmatch.fnmatch(p, pat) for p in parts):
                return True
    return False


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(256 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def is_kovcheg_bundle_dir(path: Path) -> bool:
    manifest_file = path / "manifest.json"
    if not manifest_file.is_file() or manifest_file.is_symlink():
        return False
    try:
        head = manifest_file.read_text(encoding="utf-8", errors="ignore")[:512]
        return '"schema_version"' in head and '"bundle_name"' in head
    except OSError:
        return False


def run_quiet(
    cmd: list[str],
    timeout: int = 25,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    kwargs: dict = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "ignore",
        "check": False,
        "timeout": timeout,
        "shell": False,
    }
    if env is not None:
        kwargs["env"] = env
    if cwd is not None:
        kwargs["cwd"] = str(cwd)
    if platform.system().lower() == "windows":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        return subprocess.run(cmd, **kwargs)
    except Exception:
        return subprocess.CompletedProcess(cmd, returncode=1, stdout="", stderr="")


def format_size(num_bytes: int) -> str:
    if num_bytes <= 0:
        return "0 Б"
    units = ("Б", "КБ", "МБ", "ГБ", "ТБ")
    val = float(num_bytes)
    idx = 0
    while val >= 1024.0 and idx < len(units) - 1:
        val /= 1024.0
        idx += 1
    return f"{val:.0f} {units[idx]}" if idx == 0 else f"{val:.1f} {units[idx]}"


def normalize_app_name(name: str) -> str:
    cleaned = name.lower().strip()
    cleaned = re.sub(r"\((?:x64|x86|64-bit|32-bit|arm64|user|machine)\)", "", cleaned)
    cleaned = re.sub(r"\b\d+(?:\.\d+)+\b", "", cleaned)
    cleaned = re.sub(r"[^a-zа-яё0-9]+", " ", cleaned)
    return cleaned.strip()


_LOCKED_APP_TOKENS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Google Chrome", ("chrome", "google-chrome")),
    ("Mozilla Firefox", ("firefox", "firefox-bin")),
    ("Microsoft Edge", ("msedge", "microsoft-edge")),
    ("Brave Browser", ("brave", "brave-browser")),
    ("Яндекс Браузер", ("yandex", "browser.exe")),
    ("Zen Browser", ("zen-bin", "zen.exe")),
    ("Telegram Desktop", ("telegram", "telegram-desktop")),
    ("Cursor IDE", ("cursor",)),
)


def detect_running_sensitive_apps() -> list[str]:
    """Detects running browsers/messengers whose open SQLite/tdata files may be locked."""
    sys_key = get_sys_key()
    proc_names: set[str] = set()

    if sys_key == "linux":
        proc_root = Path("/proc")
        if proc_root.is_dir():
            for entry in proc_root.iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    comm = (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip().lower()
                    if comm:
                        proc_names.add(comm)
                except OSError:
                    continue
    elif sys_key == "windows":
        res = run_quiet(["tasklist", "/FO", "CSV", "/NH"], timeout=5)
        for line in res.stdout.splitlines():
            parts = line.strip().split(",")
            if parts:
                proc_names.add(parts[0].strip('"').lower())
    else:
        res = run_quiet(["ps", "-A", "-o", "comm="], timeout=5)
        for line in res.stdout.splitlines():
            base = Path(line.strip()).name.lower()
            if base:
                proc_names.add(base)

    detected: list[str] = []
    for label, tokens in _LOCKED_APP_TOKENS:
        for pname in proc_names:
            base = pname[:-4] if pname.endswith(".exe") else pname
            if base in tokens or pname in tokens:
                detected.append(label)
                break
    return detected
