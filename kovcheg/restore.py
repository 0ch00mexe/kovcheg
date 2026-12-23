"""Safe restore engine and archive integrity verification (SHA-256 + .kovcheg HMAC)."""

from __future__ import annotations

import json
import os
import shutil
import stat
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .constants import OS_SPECIFIC_SHELL_IDS, PROTECTED_RESTORE_IDS
from .crypto import decrypt_file_kovcheg, verify_kovcheg_file
from .security import (
    apply_private_tree_permissions,
    is_safe_restore_target,
    safe_extract_zip,
    safe_join,
    secure_temp_dir,
)
from .utils import expand_dst, file_sha256, get_sys_key

LogFn = Callable[[str], None]
ProgressFn = Callable[[float], None]


@dataclass(frozen=True)
class RestoreConfig:
    source: Path
    dry_run: bool = True
    password: str = ""
    conflict_mode: str = "backup"  # "backup" | "skip" | "overwrite"
    allow_system_paths: bool = False


def _locate_manifest_dir(root: Path) -> Path | None:
    if (root / "manifest.json").is_file() and not (root / "manifest.json").is_symlink():
        return root
    children = [p for p in root.iterdir() if p.is_dir() and not p.is_symlink()]
    for child in children:
        if (child / "manifest.json").is_file() and not (child / "manifest.json").is_symlink():
            return child
    return None


def verify_bundle(
    source: Path,
    password: str = "",
    log_cb: LogFn | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Verifies archive integrity: HMAC for `.kovcheg` and SHA-256 samples for folders."""
    log = log_cb or (lambda _m: None)
    src = source.expanduser().resolve()

    if not src.exists():
        msg = f"Источник не найден: {src}"
        log(f"[ERR] {msg}")
        return False, {"error": msg}

    if src.is_file() and src.suffix == ".kovcheg":
        ok, msg = verify_kovcheg_file(src, password, cancel_event=cancel_event)
        log(f"[{'OK' if ok else 'ERR'}] {msg}")
        return ok, {"mode": "kovcheg", "message": msg}

    work_dir = _locate_manifest_dir(src) if src.is_dir() else None
    if work_dir is None:
        msg = f"manifest.json не найден в {src}"
        log(f"[ERR] {msg}")
        return False, {"error": msg}

    manifest = json.loads((work_dir / "manifest.json").read_text(encoding="utf-8"))
    checked = 0
    mismatched: list[str] = []
    missing: list[str] = []

    for entry in manifest.get("entries", []):
        if cancel_event is not None and cancel_event.is_set():
            log("[STOP] Проверка отменена")
            return False, {"cancelled": True, "checked": checked, "mismatched": mismatched, "missing": missing}
        if entry.get("status") != "collected":
            continue
        samples = entry.get("sha256_sample") or {}
        if not samples:
            continue
        try:
            bsrc = safe_join(work_dir, str(entry.get("bundle_path", "")))
        except ValueError as exc:
            mismatched.append(str(exc))
            log(f"[ERR] {exc}")
            continue

        for rel_file, expected_hash in samples.items():
            if cancel_event is not None and cancel_event.is_set():
                break
            try:
                target = bsrc if bsrc.is_file() else safe_join(bsrc, rel_file)
            except ValueError as exc:
                mismatched.append(str(exc))
                continue
            if not target.is_file() or target.is_symlink():
                missing.append(f"{entry.get('bundle_path')}/{rel_file}")
                log(f"[MISS] {entry.get('bundle_path')}/{rel_file}")
                continue
            actual = file_sha256(target)
            checked += 1
            if actual != expected_hash:
                mismatched.append(f"{entry.get('bundle_path')}/{rel_file}")
                log(f"[CORRUPT] {entry.get('bundle_path')}/{rel_file}")

    ok = not mismatched and not missing
    status = "OK" if ok else "ERR"
    log(f"[{status}] Проверено хешей: {checked} | повреждено: {len(mismatched)} | отсутствует: {len(missing)}")
    return ok, {
        "mode": "folder",
        "checked": checked,
        "mismatched": mismatched,
        "missing": missing,
    }


def _copy_file_with_conflict(src_file: Path, dst_file: Path, conflict_mode: str) -> str:
    """Copies one regular file respecting conflict mode and never following symlinks."""
    try:
        st = os.lstat(src_file)
    except OSError:
        return "skipped_error"
    if stat.S_ISLNK(st.st_mode):
        return "skipped_symlink"
    if not stat.S_ISREG(st.st_mode):
        return "skipped_special"
    if dst_file.is_symlink():
        return "skipped_dst_symlink"
    dst_file.parent.mkdir(parents=True, exist_ok=True)
    if dst_file.exists():
        if conflict_mode == "skip":
            return "skipped_exists"
        if conflict_mode == "backup":
            bak = dst_file.with_name(f"{dst_file.name}.kovcheg.bak")
            if not bak.exists():
                shutil.copy2(dst_file, bak, follow_symlinks=False)
    shutil.copy2(src_file, dst_file, follow_symlinks=False)
    return "copied"


def _parse_manifest_os(raw_os: str) -> str | None:
    low = (raw_os or "").lower()
    if "windows" in low:
        return "windows"
    if "darwin" in low or "macos" in low:
        return "darwin"
    if "linux" in low:
        return "linux"
    return None


def _restore_from_work_dir(
    work_dir: Path,
    config: RestoreConfig,
    log: LogFn,
    prog: ProgressFn,
    cancel_event: threading.Event | None,
) -> dict[str, Any]:
    mfile = work_dir / "manifest.json"
    if not mfile.is_file() or mfile.is_symlink():
        raise FileNotFoundError(f"manifest.json не найден в {work_dir}")

    manifest = json.loads(mfile.read_text(encoding="utf-8"))
    manifest_os = _parse_manifest_os(str(manifest.get("source_os") or ""))
    current_os = get_sys_key()
    entries = manifest.get("entries", [])
    total = max(1, len(entries))
    mode_label = "DRY-RUN" if config.dry_run else f"ЗАПИСЬ ({config.conflict_mode})"
    log(f"[RESTORE] {mode_label} | архив: {manifest.get('bundle_name', work_dir.name)}")

    restored_files = 0
    skipped_items = 0

    for idx, entry in enumerate(entries, start=1):
        if cancel_event is not None and cancel_event.is_set():
            log("[STOP] Восстановление остановлено пользователем")
            return {"restored_files": restored_files, "skipped": skipped_items, "cancelled": True}

        if entry.get("status") != "collected":
            prog((idx / total) * 100.0)
            continue

        bundle_rel = str(entry.get("bundle_path") or "")
        try:
            bsrc = safe_join(work_dir, bundle_rel)
        except ValueError as exc:
            log(f"[BLOCK] {exc}")
            skipped_items += 1
            prog((idx / total) * 100.0)
            continue

        if not bsrc.exists() or bsrc.is_symlink():
            prog((idx / total) * 100.0)
            continue

        entry_id = entry.get("catalog_id") or entry.get("id")
        raw_target = entry.get("target_restore_path") or entry.get("source_path") or ""

        if entry_id in PROTECTED_RESTORE_IDS:
            dst = Path.home() / "Kovcheg_Restored_System" / bsrc.name
            log(f"[SAFE] Системный файл '{entry.get('name')}' перенаправлен в {dst} (оригинал ОС не затронут)")
        elif entry_id in OS_SPECIFIC_SHELL_IDS and manifest_os and manifest_os != current_os:
            dst = Path.home() / "Kovcheg_Restored_Shell" / bsrc.name
            log(f"[SAFE] Конфиг оболочки из {manifest_os} перенаправлен в {dst} (конфиг {current_os} не затронут)")
        else:
            dst = expand_dst(raw_target, entry_id=entry_id)

        safe_ok, reason = is_safe_restore_target(dst, allow_system=config.allow_system_paths)
        if not safe_ok:
            log(f"[BLOCK] {entry.get('name')} -> {reason}")
            skipped_items += 1
            prog((idx / total) * 100.0)
            continue

        log(f"-> {entry.get('name')} => {dst}")
        if not config.dry_run:
            if bsrc.is_file():
                res = _copy_file_with_conflict(bsrc, dst, config.conflict_mode)
                if res == "copied":
                    restored_files += 1
            else:
                for cur_root, dirs, files in os.walk(bsrc, followlinks=False):
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    cp = Path(cur_root)
                    dirs[:] = [d for d in dirs if not (cp / d).is_symlink()]
                    rel = cp.relative_to(bsrc)
                    (dst / rel).mkdir(parents=True, exist_ok=True)
                    for fn in files:
                        sf = cp / fn
                        df = dst / rel / fn
                        res = _copy_file_with_conflict(sf, df, config.conflict_mode)
                        if res == "copied":
                            restored_files += 1

            if entry.get("preserve_permissions") or entry.get("sensitive"):
                apply_private_tree_permissions(dst, ssh_aware=(entry_id == "ssh"))

        prog((idx / total) * 100.0)

    log(f"[DONE] Восстановлено файлов: {restored_files} | пропущено/заблокировано разделов: {skipped_items}")
    return {"restored_files": restored_files, "skipped": skipped_items, "cancelled": False}


def run_restore(
    config: RestoreConfig,
    log_cb: LogFn | None = None,
    progress_cb: ProgressFn | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Restores a Kovcheg folder or encrypted `.kovcheg` archive safely without Zip Slip."""
    log = log_cb or (lambda _m: None)
    prog = progress_cb or (lambda _p: None)
    src = config.source.expanduser().resolve()

    if not src.exists():
        raise FileNotFoundError(f"Источник восстановления не найден: {src}")

    if src.is_file() and src.suffix == ".kovcheg":
        if not config.password:
            raise ValueError("Введите пароль для расшифровки архива .kovcheg")
        with secure_temp_dir("kovcheg_restore_") as tmp_dir:
            tmp_zip = tmp_dir / "decrypted.zip"
            extract_dir = tmp_dir / "extracted"
            log(f"[*] Проверка подписи и расшифровка {src.name}...")
            decrypt_file_kovcheg(src, tmp_zip, config.password, cancel_event=cancel_event)
            log("[*] Безопасная распаковка архива (проверка Zip Slip и симлинков)...")
            safe_extract_zip(tmp_zip, extract_dir)
            tmp_zip.unlink(missing_ok=True)
            work_dir = _locate_manifest_dir(extract_dir)
            if work_dir is None:
                raise FileNotFoundError("Внутри расшифрованного архива не найден manifest.json")
            return _restore_from_work_dir(work_dir, config, log, prog, cancel_event)

    work_dir = _locate_manifest_dir(src)
    if work_dir is None:
        raise FileNotFoundError(f"manifest.json не найден в {src}")
    return _restore_from_work_dir(work_dir, config, log, prog, cancel_event)
