"""Unified thread-safe collection engine for system backups and project exports."""

from __future__ import annotations

import json
import os
import platform
import secrets
import shutil
import stat
import threading
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .catalog import CATALOG, CATALOG_BY_ID, item_paths_for_os
from .constants import APP_VERSION, HEAVY_EXCLUDES, PRESET_IDS
from .crypto import encrypt_file_kovcheg, verify_kovcheg_file
from .exporters import (
    export_browser_treasures,
    export_hidden_treasures,
    export_it_snapshots,
    export_time_capsule_portal,
)
from .security import (
    apply_private_tree_permissions,
    chmod_private,
    get_hostname,
    is_within_directory,
    safe_join,
    sanitize_filename,
)
from .utils import (
    detect_running_sensitive_apps,
    expand_src,
    file_sha256,
    format_size,
    get_sys_key,
    is_excluded,
    is_kovcheg_bundle_dir,
)

LogFn = Callable[[str], None]
ProgressFn = Callable[[float], None]


@dataclass(frozen=True)
class CollectConfig:
    dest_dir: Path
    bundle_name: str
    selected_ids: tuple[str, ...]
    custom_entries: tuple[dict[str, Any], ...] = ()
    selected_projects: tuple[dict[str, Any], ...] = ()
    max_mb: int = 500
    extra_excludes: tuple[str, ...] = ("*.iso", "*.dmg")
    make_zip: bool = False
    encrypt: bool = False
    password: str = ""
    keep_unencrypted: bool = False
    export_browsers: bool = True
    export_hidden: bool = True
    include_secrets: bool = True
    redact_env_secrets: bool = False
    export_portal: bool = True
    sys_key: str = field(default_factory=get_sys_key)


@dataclass
class CollectResult:
    bundle_dir: Path
    archive_path: Path | None = None
    total_files: int = 0
    total_bytes: int = 0
    cancelled: bool = False
    entries_count: int = 0


def dedupe_name(base: str, used: set[str], fallback: str = "item") -> str:
    safe_base = sanitize_filename(base, fallback=fallback)
    candidate = safe_base
    suffix = 2
    while candidate.lower() in used:
        candidate = f"{safe_base}_{suffix}"
        suffix += 1
    used.add(candidate.lower())
    return candidate


def select_catalog_ids_for_preset(preset: str, sys_key: str | None = None) -> list[str]:
    target_os = sys_key or get_sys_key()
    available = [item for item in CATALOG if item_paths_for_os(item, target_os)]
    if preset in ("all", "old_life"):
        return [item["id"] for item in available]
    if preset == "default":
        return [item["id"] for item in available if item.get("default")]
    if preset in ("ai", "dev", "ai_dev"):
        ids = PRESET_IDS["ai_dev"]
        return [item["id"] for item in available if item["id"] in ids]
    if preset in PRESET_IDS:
        ids = PRESET_IDS[preset]
        return [item["id"] for item in available if item["id"] in ids]
    return [item["id"] for item in available if item.get("default")]


def copy_path_into_bundle(
    src: Path,
    dst: Path,
    excludes: list[str],
    bundle_resolved: Path,
    max_bytes: int = 0,
    cancel_event: threading.Event | None = None,
    preserve_private: bool = False,
    hash_max_bytes: int = 25 * 1024 * 1024,
) -> tuple[int, int, dict[str, str], int]:
    """Copies a file or directory safely without following symlinks or recursing into bundles.

    Returns `(files_copied, bytes_copied, sha256_map, skipped_symlinks)`.
    """
    fc, bc, skipped_symlinks = 0, 0, 0
    sha_map: dict[str, str] = {}

    if src.is_symlink():
        return 0, 0, {}, 1

    try:
        src_st = os.lstat(src)
    except OSError:
        return 0, 0, {}, 0

    if stat.S_ISREG(src_st.st_mode):
        try:
            sz = src_st.st_size
            if max_bytes == 0 or sz <= max_bytes:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst, follow_symlinks=False)
                if preserve_private:
                    chmod_private(dst, is_dir=False)
                fc, bc = 1, sz
                if sz <= hash_max_bytes:
                    sha_map[src.name] = file_sha256(dst)
        except OSError:
            pass
        return fc, bc, sha_map, skipped_symlinks

    if not stat.S_ISDIR(src_st.st_mode):
        return 0, 0, {}, 0

    for root, dirs, files in os.walk(src, followlinks=False):
        if cancel_event is not None and cancel_event.is_set():
            break

        cur_path = Path(root)
        rel_root = cur_path.relative_to(src)
        rel_str = "" if str(rel_root) == "." else str(rel_root).replace("\\", "/")

        kept_dirs: list[str] = []
        for d in dirs:
            dp = cur_path / d
            if dp.is_symlink():
                skipped_symlinks += 1
                continue
            try:
                if dp.resolve() == bundle_resolved or is_within_directory(bundle_resolved, dp):
                    continue
            except OSError:
                continue
            if is_kovcheg_bundle_dir(dp):
                continue
            rel_dir = f"{rel_str}/{d}".lstrip("/")
            if not is_excluded(rel_dir, excludes):
                kept_dirs.append(d)
        dirs[:] = kept_dirs

        target_dir = dst / rel_root
        target_dir.mkdir(parents=True, exist_ok=True)
        if preserve_private:
            chmod_private(target_dir, is_dir=True)

        for fname in files:
            if cancel_event is not None and cancel_event.is_set():
                break
            rel_file = f"{rel_str}/{fname}".lstrip("/")
            if is_excluded(rel_file, excludes):
                continue
            sf = cur_path / fname
            try:
                st = os.lstat(sf)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                skipped_symlinks += 1
                continue
            if not stat.S_ISREG(st.st_mode):
                # Skip FIFOs (named pipes), Unix sockets, and device nodes so copy never blocks
                continue
            df = target_dir / fname
            try:
                sz = st.st_size
                if max_bytes > 0 and sz > max_bytes:
                    continue
                shutil.copy2(sf, df, follow_symlinks=False)
                if preserve_private:
                    chmod_private(df, is_dir=False)
                fc += 1
                bc += sz
                if len(sha_map) < 250 and sz <= hash_max_bytes:
                    sha_map[rel_file] = file_sha256(df)
            except OSError:
                pass

    return fc, bc, sha_map, skipped_symlinks


def _create_zip_no_symlinks(bundle_dir: Path, zip_path: Path, cancel_event: threading.Event | None = None) -> Path:
    """Packs `bundle_dir` into a standard ZIP archive strictly skipping symlinks and special files."""
    base_name = bundle_dir.name
    tmp_zip = zip_path.with_name(f".{zip_path.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}")
    try:
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
            for root, dirs, files in os.walk(bundle_dir, followlinks=False):
                if cancel_event is not None and cancel_event.is_set():
                    raise InterruptedError("Упаковка в ZIP отменена")
                cp = Path(root)
                dirs[:] = [d for d in dirs if not (cp / d).is_symlink()]
                for fn in files:
                    if cancel_event is not None and cancel_event.is_set():
                        raise InterruptedError("Упаковка в ZIP отменена")
                    fp = cp / fn
                    try:
                        if not stat.S_ISREG(os.lstat(fp).st_mode):
                            continue
                    except OSError:
                        continue
                    arcname = f"{base_name}/{fp.relative_to(bundle_dir).as_posix()}"
                    zf.write(fp, arcname)
        chmod_private(tmp_zip, is_dir=False)
        os.replace(tmp_zip, zip_path)
        return zip_path
    except Exception:
        tmp_zip.unlink(missing_ok=True)
        raise


def _build_queue(config: CollectConfig) -> list[dict[str, Any]]:
    queue: list[dict[str, Any]] = []
    extra_exc = list(config.extra_excludes)
    sys_key = config.sys_key

    for item_id in config.selected_ids:
        item = CATALOG_BY_ID.get(item_id)
        if not item:
            continue
        raw_paths = item_paths_for_os(item, sys_key)
        if not raw_paths:
            continue
        if len(raw_paths) == 1:
            queue.append(
                {
                    "id": item["id"],
                    "name": item["name"],
                    "category": item.get("category", "apps"),
                    "bundle_path": item["bundle_path"],
                    "source_path": raw_paths[0],
                    "target_restore_path": raw_paths[0],
                    "exclude": list(dict.fromkeys([*HEAVY_EXCLUDES, *item.get("exclude", []), *extra_exc])),
                    "preserve_permissions": bool(item.get("preserve_permissions", False)),
                    "sensitive": bool(item.get("sensitive", False)),
                }
            )
        else:
            used_sub: set[str] = set()
            for rpath in raw_paths:
                fname = dedupe_name(Path(rpath).name, used_sub, fallback="file")
                queue.append(
                    {
                        "id": f"{item['id']}:{fname}",
                        "catalog_id": item["id"],
                        "name": f"{item['name']} ({Path(rpath).name})",
                        "category": item.get("category", "keys"),
                        "bundle_path": f"{item['bundle_path']}/{fname}",
                        "source_path": rpath,
                        "target_restore_path": rpath,
                        "exclude": list(dict.fromkeys([*HEAVY_EXCLUDES, *item.get("exclude", []), *extra_exc])),
                        "preserve_permissions": bool(item.get("preserve_permissions", False)),
                        "sensitive": bool(item.get("sensitive", False)),
                    }
                )

    used_custom: set[str] = set()
    for idx, custom in enumerate(config.custom_entries, start=1):
        src_str = str(custom.get("source_path") or "")
        if not src_str:
            continue
        cname = dedupe_name(Path(src_str).name or f"custom_{idx}", used_custom, fallback=f"custom_{idx}")
        queue.append(
            {
                "id": custom.get("id") or f"custom_{idx}",
                "name": custom.get("name") or f"Своя папка: {cname}",
                "category": "personal",
                "bundle_path": f"07_Custom/{cname}",
                "source_path": src_str,
                "target_restore_path": src_str,
                "exclude": list(dict.fromkeys([*HEAVY_EXCLUDES, *extra_exc])),
                "preserve_permissions": bool(custom.get("preserve_permissions", False)),
                "sensitive": False,
            }
        )

    used_projects: set[str] = set()
    for idx, proj in enumerate(config.selected_projects, start=1):
        pname = dedupe_name(str(proj.get("name") or f"project_{idx}"), used_projects, fallback=f"project_{idx}")
        queue.append(
            {
                "id": f"project_{idx}_{pname}",
                "name": f"Проект: {proj.get('name', pname)}",
                "category": "projects",
                "bundle_path": f"09_Projects/{pname}",
                "source_path": str(proj["path"]),
                "target_restore_path": f"~/Projects/{pname}",
                "exclude": list(dict.fromkeys([*HEAVY_EXCLUDES, *extra_exc])),
                "preserve_permissions": False,
                "sensitive": bool(proj.get("has_env", False)),
            }
        )

    return queue


def run_collection(
    config: CollectConfig,
    log_cb: LogFn | None = None,
    progress_cb: ProgressFn | None = None,
    cancel_event: threading.Event | None = None,
) -> CollectResult:
    """Executes a full offline collection pass safely and writes manifest + HTML portal."""
    log = log_cb or (lambda _msg: None)
    prog = progress_cb or (lambda _pct: None)

    if config.encrypt and not config.password:
        raise ValueError("Укажите пароль для шифрования архива .kovcheg")

    safe_bname = sanitize_filename(config.bundle_name, fallback=f"Kovcheg_{get_hostname()}")
    ts = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    dest_root = config.dest_dir.expanduser().resolve()
    bundle_dir = dest_root / f"{safe_bname}_{ts}"
    bundle_dir.mkdir(parents=True, exist_ok=True)
    bundle_resolved = bundle_dir.resolve()

    (bundle_dir / "manifest.json").write_text(
        json.dumps({"schema_version": APP_VERSION, "bundle_name": safe_bname, "status": "in_progress"}, ensure_ascii=False),
        encoding="utf-8",
    )

    log(f"[START] Ковчег v{APP_VERSION} -> {bundle_dir}")

    running = detect_running_sensitive_apps()
    if running:
        log(f"[WARN] Запущены приложения с открытыми базами: {', '.join(running)} (возможны блокировки файлов)")

    queue = _build_queue(config)
    total_steps = max(1, len(queue))
    max_bytes = max(0, config.max_mb) * 1024 * 1024

    manifest_entries: list[dict[str, Any]] = []
    total_files = 0
    total_bytes = 0
    cancelled = False

    for idx, entry in enumerate(queue, start=1):
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            log("[STOP] Сбор остановлен пользователем")
            break

        src = expand_src(entry["source_path"])
        dst = safe_join(bundle_resolved, entry["bundle_path"])
        log(f"[{idx}/{total_steps}] {entry['name']}")

        if not src.exists():
            log("    [SKIP] Не найдено")
            manifest_entries.append({**entry, "status": "not_found", "files_copied": 0, "bytes_copied": 0})
            prog((idx / total_steps) * 80.0)
            continue

        if src.is_symlink():
            log("    [SKIP] Символическая ссылка пропущена из соображений безопасности")
            manifest_entries.append({**entry, "status": "skipped_symlink", "files_copied": 0, "bytes_copied": 0})
            prog((idx / total_steps) * 80.0)
            continue

        src_resolved = src.resolve()
        if src_resolved == bundle_resolved or is_within_directory(bundle_resolved, src_resolved):
            log("    [SKIP] Защита от рекурсивного копирования")
            manifest_entries.append({**entry, "status": "skipped_self", "files_copied": 0, "bytes_copied": 0})
            prog((idx / total_steps) * 80.0)
            continue

        preserve_priv = bool(entry.get("preserve_permissions") or entry.get("sensitive"))
        fc, bc, sha_map, skipped_links = copy_path_into_bundle(
            src=src,
            dst=dst,
            excludes=entry["exclude"],
            bundle_resolved=bundle_resolved,
            max_bytes=max_bytes,
            cancel_event=cancel_event,
            preserve_private=preserve_priv,
        )
        if preserve_priv and dst.exists():
            apply_private_tree_permissions(dst, ssh_aware=(entry["id"] == "ssh"))

        total_files += fc
        total_bytes += bc
        link_note = f", симлинков пропущено: {skipped_links}" if skipped_links else ""
        log(f"    [OK] {fc} файлов ({format_size(bc)}{link_note})")
        manifest_entries.append(
            {
                **entry,
                "status": "collected",
                "files_copied": fc,
                "bytes_copied": bc,
                "sha256_sample": sha_map,
            }
        )
        prog((idx / total_steps) * 80.0)

    snaps: list[str] = []
    apps: list[dict] = []
    browser_exports: list[str] = []
    hidden_exports: list[str] = []

    if not cancelled:
        if config.export_browsers:
            log("[*] Экспорт закладок и истории браузеров...")
            browser_exports = export_browser_treasures(bundle_dir)
        prog(85.0)

        if config.export_hidden:
            log("[*] Снимок окружения и настроек ОС...")
            hidden_exports = export_hidden_treasures(
                bundle_dir,
                include_secrets=config.include_secrets,
                redact_env_secrets=config.redact_env_secrets,
            )
        prog(90.0)

        log("[*] Список установленных программ и пакетов...")
        snaps, apps = export_it_snapshots(bundle_dir)
        prog(94.0)

    all_snapshots = snaps + browser_exports + hidden_exports
    manifest: dict[str, Any] = {
        "schema_version": APP_VERSION,
        "status": "cancelled" if cancelled else "completed",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "hostname": get_hostname(),
        "source_os": f"{platform.system()} {platform.release()}",
        "bundle_name": safe_bname,
        "total_files": total_files,
        "total_size_bytes": total_bytes,
        "entries": manifest_entries,
        "system_snapshots": all_snapshots,
        "browser_exports": browser_exports,
        "hidden_exports": hidden_exports,
        "discovered_projects": list(config.selected_projects),
    }

    if not cancelled and config.export_portal:
        portal_file = export_time_capsule_portal(bundle_dir, manifest, apps, list(config.selected_projects))
        manifest["system_snapshots"].insert(0, portal_file)
        manifest["time_capsule_html"] = portal_file

    (bundle_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    archive_path: Path | None = None
    if not cancelled and (config.make_zip or config.encrypt):
        log("[*] Упаковка в ZIP...")
        zpath = bundle_dir.with_suffix(".zip")
        _create_zip_no_symlinks(bundle_dir, zpath, cancel_event=cancel_event)
        prog(97.0)
        if config.encrypt:
            epath = zpath.with_suffix(".zip.kovcheg")
            log("[*] Потоковое шифрование KOVCHEG2 (PBKDF2 + HMAC-SHA256)...")
            try:
                encrypt_file_kovcheg(zpath, epath, config.password, cancel_event=cancel_event)
            finally:
                zpath.unlink(missing_ok=True)
            ok_v, msg_v = verify_kovcheg_file(epath, config.password, cancel_event=cancel_event)
            if not ok_v:
                raise RuntimeError(f"Контрольная проверка шифроархива не пройдена: {msg_v}")
            archive_path = epath
            log(f"[OK] Шифроархив создан и проверен: {epath}")
            if not config.keep_unencrypted:
                shutil.rmtree(bundle_dir, ignore_errors=True)
                log("[OK] Незашифрованная промежуточная папка удалена")
        else:
            archive_path = zpath
            log(f"[OK] ZIP-архив создан: {zpath}")

    prog(100.0)
    if not cancelled:
        log(f"[DONE] Файлов: {total_files} ({format_size(total_bytes)}) -> {bundle_dir}")

    return CollectResult(
        bundle_dir=bundle_dir,
        archive_path=archive_path,
        total_files=total_files,
        total_bytes=total_bytes,
        cancelled=cancelled,
        entries_count=len(manifest_entries),
    )


def run_projects_export(
    projects: list[dict[str, Any]],
    dest_dir: Path,
    bundle_name: str,
    max_mb: int = 500,
    extra_excludes: tuple[str, ...] = ("*.iso", "*.dmg"),
    log_cb: LogFn | None = None,
    progress_cb: ProgressFn | None = None,
    cancel_event: threading.Event | None = None,
) -> CollectResult:
    """Exports only selected projects from Project Radar into a standalone archive folder."""
    cfg = CollectConfig(
        dest_dir=dest_dir,
        bundle_name=f"{sanitize_filename(bundle_name, fallback='Kovcheg')}_Projects",
        selected_ids=(),
        selected_projects=tuple(projects),
        max_mb=max_mb,
        extra_excludes=extra_excludes,
        export_browsers=False,
        export_hidden=False,
        export_portal=True,
    )
    return run_collection(cfg, log_cb=log_cb, progress_cb=progress_cb, cancel_event=cancel_event)
