"""Security primitives: path traversal guards, Zip Slip defense, symlink checks, permissions."""

from __future__ import annotations

import contextlib
import os
import platform
import re
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import Iterator

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_PUBLIC_KEY_SUFFIXES = frozenset({".pub", ".crt", ".pem"})
_PUBLIC_SSH_NAMES = frozenset({"known_hosts", "known_hosts.old", "authorized_keys"})


def get_hostname() -> str:
    """Returns local machine hostname without importing the `socket` module."""
    raw = platform.node() or os.environ.get("COMPUTERNAME") or os.environ.get("HOSTNAME") or "local-pc"
    cleaned = sanitize_filename(raw, fallback="local-pc")
    return cleaned


def sanitize_filename(name: str, fallback: str = "archive", max_len: int = 80) -> str:
    """Strips path separators, traversal sequences, control chars, and OS-reserved names."""
    cleaned = re.sub(r"[\x00-\x1f<>:\"/\\|?*]+", "_", (name or "").strip())
    cleaned = re.sub(r"\.{2,}", "_", cleaned).strip(" ._-")
    if not cleaned or cleaned.upper() in _WINDOWS_RESERVED_NAMES:
        return fallback
    return cleaned[:max_len]


def is_within_directory(base: Path, target: Path) -> bool:
    """Returns True iff resolved `target` is equal to or inside resolved `base`."""
    try:
        base_r = base.resolve()
        target_r = target.resolve()
        target_r.relative_to(base_r)
        return True
    except (ValueError, OSError):
        return False


def safe_join(base: Path, rel_path: str) -> Path:
    """Safely joins a relative manifest/archive path onto `base`, rejecting traversal."""
    if not rel_path or "\x00" in rel_path:
        raise ValueError(f"Некорректный относительный путь: {rel_path!r}")
    norm = rel_path.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        raise ValueError(f"Абсолютный путь запрещён в архиве: {rel_path!r}")
    parts = [p for p in PurePosixPath(norm).parts if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise ValueError(f"Обнаружен выход за пределы архива (path traversal): {rel_path!r}")

    base_resolved = base.resolve()
    candidate = base_resolved.joinpath(*parts)

    # Check intermediate existing components for symlinks escaping base
    cur = base_resolved
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Символическая ссылка запрещена внутри архива: {rel_path!r}")

    if not is_within_directory(base_resolved, candidate):
        raise ValueError(f"Путь выходит за пределы каталога: {rel_path!r}")
    return candidate


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0o170000
    return mode == stat.S_IFLNK


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    max_total_bytes: int = 200 * 1024 * 1024 * 1024,
    max_files: int = 500_000,
) -> Path:
    """Extracts a ZIP archive safely with Zip Slip, symlink, and zip-bomb protections."""
    dest_resolved = dest_dir.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)

    extracted_bytes = 0
    extracted_files = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > max_files:
            raise ValueError(f"Слишком много записей в архиве ({len(infos)} > {max_files})")

        for info in infos:
            if _is_zip_symlink(info):
                raise ValueError(f"Архив содержит символическую ссылку, распаковка отклонена: {info.filename!r}")

            if info.is_dir():
                rel_dir = info.filename.rstrip("/")
                if rel_dir in ("", "."):
                    continue
                target_dir = safe_join(dest_resolved, rel_dir)
                target_dir.mkdir(parents=True, exist_ok=True)
                continue

            target_file = safe_join(dest_resolved, info.filename)
            target_file.parent.mkdir(parents=True, exist_ok=True)

            extracted_files += 1
            with zf.open(info, "r") as src_fp, target_file.open("wb") as dst_fp:
                while True:
                    chunk = src_fp.read(256 * 1024)
                    if not chunk:
                        break
                    extracted_bytes += len(chunk)
                    if extracted_bytes > max_total_bytes:
                        raise ValueError("Превышен допустимый объём распаковки архива (защита от zip-bomb)")
                    dst_fp.write(chunk)

    return dest_resolved


def is_safe_restore_target(dst: Path, allow_system: bool = False) -> tuple[bool, str]:
    """Validates that a restore destination does not target sensitive OS system directories."""
    try:
        resolved = dst.expanduser().resolve()
    except OSError as exc:
        return False, f"Не удалось разрешить путь назначения: {exc}"

    home = Path.home().resolve()
    sys_name = platform.system().lower()

    if resolved == home:
        return False, f"Запрещено восстановление напрямую в корень домашнего каталога: {resolved}"

    if sys_name == "windows":
        low = str(resolved).lower()
        sys_root = os.environ.get("SystemRoot", "C:\\Windows").rstrip("\\").lower()
        prog_files = os.environ.get("ProgramFiles", "C:\\Program Files").rstrip("\\").lower()
        prog_files_x86 = os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)").rstrip("\\").lower()
        prog_data = os.environ.get("ProgramData", "C:\\ProgramData").rstrip("\\").lower()
        blocked_prefixes = {
            "c:\\windows",
            "c:\\program files",
            "c:\\program files (x86)",
            "c:\\programdata",
            sys_root,
            prog_files,
            prog_files_x86,
            prog_data,
        }
        if any(low == b or low.startswith(b + "\\") for b in blocked_prefixes if b) and not allow_system:
            return False, f"Системный каталог Windows защищён от перезаписи: {resolved}"
        if not is_within_directory(home, resolved) and not allow_system:
            return False, f"Путь находится вне домашнего каталога пользователя: {resolved}"
        return True, ""

    blocked_posix = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/sys", "/proc", "/dev", "/var", "/root")
    posix_str = str(resolved)
    if posix_str == "/" or (any(posix_str == b or posix_str.startswith(b + "/") for b in blocked_posix) and not allow_system):
        return False, f"Системный каталог защищён от перезаписи: {resolved}"
    if not is_within_directory(home, resolved) and not allow_system:
        return False, f"Путь находится вне домашнего каталога ({home}): {resolved}"
    return True, ""


def chmod_private(path: Path, is_dir: bool = False) -> None:
    """Restricts file/dir permissions to owner-only on POSIX (0o700 dir / 0o600 file)."""
    if platform.system().lower() == "windows":
        return
    try:
        if path.is_symlink():
            return
        os.chmod(path, 0o700 if is_dir else 0o600)
    except OSError:
        pass


def apply_private_tree_permissions(root: Path, ssh_aware: bool = False) -> None:
    """Recursively applies strict owner-only permissions on POSIX after copy/restore."""
    if platform.system().lower() == "windows" or not root.exists() or root.is_symlink():
        return
    if root.is_file():
        chmod_private(root, is_dir=False)
        return

    chmod_private(root, is_dir=True)
    for cur_root, dirs, files in os.walk(root, followlinks=False):
        cp = Path(cur_root)
        chmod_private(cp, is_dir=True)
        for d in dirs:
            dp = cp / d
            if not dp.is_symlink():
                chmod_private(dp, is_dir=True)
        for fn in files:
            fp = cp / fn
            if fp.is_symlink():
                continue
            if ssh_aware and (fp.suffix.lower() in _PUBLIC_KEY_SUFFIXES or fp.name in _PUBLIC_SSH_NAMES):
                try:
                    os.chmod(fp, 0o644)
                except OSError:
                    pass
            else:
                chmod_private(fp, is_dir=False)


@contextlib.contextmanager
def secure_temp_dir(prefix: str = "kovcheg_") -> Iterator[Path]:
    """Creates a 0o700 temporary directory and guarantees cleanup on exit."""
    tmp_path = Path(tempfile.mkdtemp(prefix=prefix))
    chmod_private(tmp_path, is_dir=True)
    try:
        yield tmp_path
    finally:
        shutil.rmtree(tmp_path, ignore_errors=True)


def copy_sqlite_with_wal(src_db: Path, tmp_dir: Path) -> Path:
    """Copies an SQLite database along with its -wal and -shm journals into tmp_dir."""
    if src_db.is_symlink() or not src_db.is_file():
        raise FileNotFoundError(f"SQLite database is missing or symlink: {src_db}")
    dst_db = tmp_dir / src_db.name
    shutil.copy2(src_db, dst_db, follow_symlinks=False)
    chmod_private(dst_db, is_dir=False)
    for suffix in ("-wal", "-shm"):
        sidecar = Path(f"{src_db}{suffix}")
        if sidecar.is_file() and not sidecar.is_symlink():
            dst_sidecar = Path(f"{dst_db}{suffix}")
            try:
                shutil.copy2(sidecar, dst_sidecar, follow_symlinks=False)
                chmod_private(dst_sidecar, is_dir=False)
            except OSError:
                pass
    return dst_db


def _percent_decode(text: str) -> str:
    """Pure-stdlib UTF-8 percent decoder for local file:// URIs without importing urllib."""
    out = bytearray()
    raw = text.encode("utf-8", errors="ignore")
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == 0x25 and i + 2 < n:  # '%'
            hex_part = raw[i + 1 : i + 3]
            try:
                out.append(int(hex_part, 16))
                i += 3
                continue
            except ValueError:
                pass
        out.append(raw[i])
        i += 1
    return out.decode("utf-8", errors="ignore")


def file_uri_to_path(uri: str, is_windows: bool | None = None) -> Path | None:
    """Converts a local `file://` URI to a filesystem Path without importing `urllib`."""
    if not uri or not uri.startswith("file://"):
        return None
    rest = uri[len("file://") :]
    if rest.lower().startswith("localhost/"):
        rest = rest[len("localhost") :]
    # Strip optional query/fragment
    for sep in ("?", "#"):
        if sep in rest:
            rest = rest.split(sep, 1)[0]
    decoded = _percent_decode(rest)
    win = (platform.system().lower() == "windows") if is_windows is None else is_windows
    if win and decoded.startswith("/") and len(decoded) > 2 and decoded[2] == ":":
        decoded = decoded[1:]
    if not decoded:
        return None
    return Path(decoded)
