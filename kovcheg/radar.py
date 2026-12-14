"""Smart Project Radar (IDE workspaces + disk scan) and Multi-PC Vault search."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import sqlite3
import threading
from pathlib import Path

from .security import copy_sqlite_with_wal, file_uri_to_path, secure_temp_dir
from .utils import expand_src, get_sys_key, is_kovcheg_bundle_dir, run_quiet

PROJECT_MARKERS: frozenset[str] = frozenset(
    {
        ".git",
        "package.json",
        "pyproject.toml",
        "requirements.txt",
        "Cargo.toml",
        "go.mod",
        "AGENTS.md",
        "CLAUDE.md",
        ".cursorrules",
        "docker-compose.yml",
        "docker-compose.yaml",
        "Makefile",
        "composer.json",
    }
)

SKIP_SCAN_DIRS: frozenset[str] = frozenset(
    {
        "node_modules",
        ".git",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        "target",
        "Windows",
        "Program Files",
        "Program Files (x86)",
        "ProgramData",
        "$Recycle.Bin",
        "System Volume Information",
        "AppData",
        "Library",
        ".cache",
        ".local",
        ".npm",
        ".cargo",
        ".rustup",
        "Kovcheg_Backups",
    }
)


def _extract_ide_recent_folders() -> list[Path]:
    """Reads recent workspace paths from Cursor / VS Code storage.json and state.vscdb."""
    found: list[Path] = []
    sys_key = get_sys_key()
    if sys_key == "windows":
        bases = [expand_src(r"%APPDATA%\Cursor\User\globalStorage"), expand_src(r"%APPDATA%\Code\User\globalStorage")]
    elif sys_key == "darwin":
        bases = [
            Path.home() / "Library/Application Support/Cursor/User/globalStorage",
            Path.home() / "Library/Application Support/Code/User/globalStorage",
        ]
    else:
        bases = [Path.home() / ".config/Cursor/User/globalStorage", Path.home() / ".config/Code/User/globalStorage"]

    for base in bases:
        sjson = base / "storage.json"
        if sjson.is_file() and not sjson.is_symlink():
            try:
                raw = sjson.read_text(encoding="utf-8", errors="ignore")
                for uri in re.findall(r'"file://[^"]+"', raw):
                    p = file_uri_to_path(uri.strip('"'))
                    if p and p.is_dir() and not p.is_symlink():
                        found.append(p)
            except OSError:
                pass

        vscdb = base / "state.vscdb"
        if vscdb.is_file() and not vscdb.is_symlink():
            try:
                with secure_temp_dir("kovcheg_ide_") as tmp_dir:
                    tmp_db = copy_sqlite_with_wal(vscdb, tmp_dir)
                    conn = sqlite3.connect(str(tmp_db))
                    try:
                        for (val,) in conn.execute(
                            "SELECT value FROM ItemTable WHERE key = 'history.recentlyOpenedPathsList'"
                        ):
                            for uri in re.findall(r'"file://[^"]+"', str(val)):
                                p = file_uri_to_path(uri.strip('"'))
                                if p and p.is_dir() and not p.is_symlink():
                                    found.append(p)
                    finally:
                        conn.close()
            except Exception:
                pass

    return found


def _quick_project_stats(proj_dir: Path) -> tuple[int, bool, bool]:
    """Estimates clean source size (excluding heavy build dirs), checks .env and git dirty status."""
    total_size = 0
    has_env = False
    file_budget = 600
    for root, dirs, files in os.walk(proj_dir, followlinks=False):
        dirs[:] = [
            d
            for d in dirs
            if d not in SKIP_SCAN_DIRS and not d.startswith(".git") and not (Path(root) / d).is_symlink()
        ]
        for fn in files:
            if fn == ".env" or fn.startswith(".env."):
                has_env = True
            file_budget -= 1
            if file_budget <= 0:
                break
            fp = Path(root) / fn
            if fp.is_symlink():
                continue
            try:
                total_size += fp.stat().st_size
            except OSError:
                pass
        if file_budget <= 0:
            break

    git_dirty = False
    if (proj_dir / ".git").exists() and shutil.which("git"):
        git_env = dict(os.environ)
        git_env["GIT_OPTIONAL_LOCKS"] = "0"
        res = run_quiet(["git", "status", "--porcelain"], timeout=3, env=git_env, cwd=proj_dir)
        git_dirty = bool(res.stdout.strip())

    return total_size, has_env, git_dirty


def discover_user_projects(
    extra_roots: list[str] | None = None,
    max_projects: int = 80,
    cancel_event: threading.Event | None = None,
) -> list[dict]:
    """Finds user coding/AI projects from Cursor, VS Code, and standard user/drive folders."""
    candidates: list[Path] = _extract_ide_recent_folders()
    home = Path.home()
    scan_roots = [
        home / "Projects",
        home / "projects",
        home / "Dev",
        home / "dev",
        home / "Code",
        home / "code",
        home / "Work",
        home / "work",
        home / "Workspace",
        home / "workspace",
        home / "GitHub",
        home / "github",
        home / "Repos",
        home / "repos",
        home / "src",
        home / "source" / "repos",
        home / "Desktop",
        home / "Documents",
    ]
    if platform.system().lower() == "windows":
        for drv in ("C:", "D:", "E:"):
            for sub in ("Projects", "Dev", "Code", "Work", "Repos", "GitHub", "Workspace"):
                scan_roots.append(Path(f"{drv}\\{sub}"))

    extra_resolved: set[Path] = set()
    if extra_roots:
        for r in extra_roots:
            ep = Path(r).expanduser()
            scan_roots.append(ep)
            try:
                extra_resolved.add(ep.resolve())
            except OSError:
                pass

    results_by_path: dict[str, dict] = {}

    def inspect_candidate(p: Path, source_hint: str) -> None:
        if len(results_by_path) >= max_projects:
            return
        if cancel_event is not None and cancel_event.is_set():
            return
        if p.is_symlink():
            return
        try:
            rp = p.resolve()
        except OSError:
            return
        key = str(rp)
        if key in results_by_path or not rp.is_dir() or is_kovcheg_bundle_dir(rp):
            return
        if rp.name in SKIP_SCAN_DIRS or rp == home:
            return
        try:
            names = {entry.name for entry in rp.iterdir()}
        except OSError:
            return
        markers = sorted(names & PROJECT_MARKERS)
        if not markers and source_hint != "ide":
            return
        sz, has_env, git_dirty = _quick_project_stats(rp)
        results_by_path[key] = {
            "name": rp.name,
            "path": key,
            "markers": markers or ["IDE workspace"],
            "has_env": has_env,
            "git_dirty": git_dirty,
            "size_bytes": sz,
            "source": source_hint,
        }

    for cand in candidates:
        if cancel_event is not None and cancel_event.is_set():
            break
        inspect_candidate(cand, "ide")

    seen_roots: set[Path] = set()
    for root in scan_roots:
        if cancel_event is not None and cancel_event.is_set():
            break
        if not root.is_dir() or root.is_symlink():
            continue
        try:
            root_resolved = root.resolve()
        except OSError:
            continue
        if root_resolved in seen_roots:
            continue
        seen_roots.add(root_resolved)

        if root_resolved in extra_resolved:
            try:
                if {e.name for e in root_resolved.iterdir()} & PROJECT_MARKERS:
                    inspect_candidate(root_resolved, "disk")
                    continue
            except OSError:
                pass

        base_depth = len(root_resolved.parts)
        for cur_root, dirs, _ in os.walk(root_resolved, followlinks=False):
            if len(results_by_path) >= max_projects or (cancel_event is not None and cancel_event.is_set()):
                break
            cp = Path(cur_root)
            depth = len(cp.parts) - base_depth
            if depth > 2:
                dirs[:] = []
                continue
            dirs[:] = [
                d
                for d in dirs
                if d not in SKIP_SCAN_DIRS
                and not (cp / d).is_symlink()
                and not is_kovcheg_bundle_dir(cp / d)
            ]
            if cp != root_resolved:
                try:
                    names = {e.name for e in cp.iterdir()}
                except OSError:
                    continue
                if names & PROJECT_MARKERS:
                    inspect_candidate(cp, "disk")
                    dirs[:] = []

    return sorted(
        results_by_path.values(),
        key=lambda x: (not x["git_dirty"], not x["has_env"], x["name"].lower()),
    )


def search_vault_archives(vault_root: Path, query: str) -> list[str]:
    """Searches across multiple Kovcheg archives (old Windows + old Linux/macOS) in one vault folder."""
    q = query.strip().lower()
    hits: list[str] = []
    manifests = (
        list(vault_root.glob("manifest.json"))
        + list(vault_root.glob("*/manifest.json"))
        + list(vault_root.glob("*/*/manifest.json"))
    )
    seen: set[Path] = set()
    for mf in manifests:
        if mf.is_symlink():
            continue
        try:
            rmf = mf.resolve()
        except OSError:
            continue
        if rmf in seen:
            continue
        seen.add(rmf)
        try:
            data = json.loads(rmf.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(data.get("entries"), list):
            continue
        bdir = rmf.parent
        host = f"{data.get('hostname', bdir.name)} ({data.get('source_os', '?')})"
        matches_here: list[str] = []
        for e in data.get("entries", []):
            if e.get("status") != "collected":
                continue
            text = f"{e.get('name', '')} {e.get('bundle_path', '')} {e.get('source_path', '')}".lower()
            if not q or q in text:
                matches_here.append(f"  [Раздел]    {e.get('name')} -> {bdir / e.get('bundle_path', '')}")
        for p in data.get("discovered_projects", []):
            text = f"{p.get('name', '')} {p.get('path', '')} {' '.join(p.get('markers', []))}".lower()
            if not q or q in text:
                matches_here.append(f"  [Проект]    {p.get('name')} ({p.get('path')})")
        apps_file = bdir / "06_System_Packages" / "installed_apps.json"
        if apps_file.is_file() and not apps_file.is_symlink():
            try:
                adata = json.loads(apps_file.read_text(encoding="utf-8"))
                for a in adata.get("apps", []):
                    if q and q in (a.get("name", "") + " " + a.get("publisher", "")).lower():
                        matches_here.append(f"  [Программа] {a.get('name')} {a.get('version', '')}".rstrip())
            except Exception:
                pass
        if matches_here:
            hits.append(f"// {host} | {bdir.name}")
            hits.extend(matches_here[:60])
            hits.append("")
    return hits
