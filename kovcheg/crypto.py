"""Streaming authenticated encryption (KOVCHEG2) with KOVCHEG1 read compatibility.

Uses only Python standard library (`hashlib`, `hmac`, `os`, `struct`):
- Key derivation: PBKDF2-HMAC-SHA256 (200,000 iterations, 16-byte random salt -> 32B enc + 32B mac)
- Cipher: SHA-256 CTR stream with fast block-level int XOR (constant ~3 MiB RAM)
- Integrity: Encrypt-then-MAC with HMAC-SHA256 verified before writing decrypted output
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import struct
import threading
from pathlib import Path
from typing import Callable

from .constants import CRYPTO_CHUNK_SIZE, MAGIC_V1, MAGIC_V2, PBKDF2_ITERATIONS
from .security import chmod_private

_HEADER_V2_LEN = 8 + 16 + 16 + 4  # MAGIC_V2 + salt + nonce + chunk_size
_HEADER_V1_LEN = 8 + 16 + 16 + 32  # MAGIC_V1 + salt + nonce + mac
_MAC_LEN = 32


def derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
    master = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=64)
    return master[:32], master[32:]


def _xor_chunk(enc_key: bytes, nonce: bytes, data: bytes, start_counter: int) -> tuple[bytes, int]:
    """Generates SHA-256 CTR keystream for `data` and XORs it in C via big-int arithmetic."""
    n = len(data)
    if n == 0:
        return b"", start_counter
    num_blocks = (n + 31) // 32
    prefix = enc_key + nonce
    sha = hashlib.sha256
    blocks = [sha(prefix + (start_counter + i).to_bytes(8, "big")).digest() for i in range(num_blocks)]
    keystream = b"".join(blocks)[:n]
    xored = (int.from_bytes(data, "big") ^ int.from_bytes(keystream, "big")).to_bytes(n, "big")
    return xored, start_counter + num_blocks


def encrypt_file_kovcheg(
    src_path: Path,
    dst_path: Path,
    password: str,
    chunk_size: int = CRYPTO_CHUNK_SIZE,
    progress_cb: Callable[[int, int], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> None:
    """Encrypts `src_path` to `dst_path` in streaming KOVCHEG2 format with atomic write and 0o600."""
    if not password:
        raise ValueError("Пароль шифрования не может быть пустым")
    if chunk_size < 4096 or chunk_size > 16 * 1024 * 1024:
        raise ValueError("Недопустимый размер чанка шифрования")
    chunk_size = (chunk_size // 32) * 32

    salt = os.urandom(16)
    nonce = os.urandom(16)
    enc_key, mac_key = derive_keys(password, salt)
    header = MAGIC_V2 + salt + nonce + struct.pack(">I", chunk_size)

    total_size = src_path.stat().st_size
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dst_path.with_name(f".{dst_path.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}")

    mac = hmac.new(mac_key, header, hashlib.sha256)
    counter = 0
    processed = 0

    try:
        with src_path.open("rb") as in_fp, tmp_path.open("wb") as out_fp:
            chmod_private(tmp_path, is_dir=False)
            out_fp.write(header)
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise InterruptedError("Шифрование отменено пользователем")
                chunk = in_fp.read(chunk_size)
                if not chunk:
                    break
                ct, counter = _xor_chunk(enc_key, nonce, chunk, counter)
                mac.update(ct)
                out_fp.write(ct)
                processed += len(chunk)
                if progress_cb is not None:
                    progress_cb(processed, total_size)
            out_fp.write(mac.digest())
        chmod_private(tmp_path, is_dir=False)
        os.replace(tmp_path, dst_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def verify_kovcheg_file(
    enc_path: Path,
    password: str,
    cancel_event: threading.Event | None = None,
) -> tuple[bool, str]:
    """Verifies `.kovcheg` header and HMAC-SHA256 in streaming mode without extracting data."""
    if not enc_path.is_file():
        return False, f"Файл не найден: {enc_path}"
    if not password:
        return False, "Не указан пароль для проверки .kovcheg"

    file_size = enc_path.stat().st_size
    with enc_path.open("rb") as fp:
        magic = fp.read(8)
        if magic == MAGIC_V2:
            if file_size < _HEADER_V2_LEN + _MAC_LEN:
                return False, "Файл .kovcheg повреждён (усечён заголовок KOVCHEG2)"
            rest_hdr = fp.read(_HEADER_V2_LEN - 8)
            salt = rest_hdr[0:16]
            nonce = rest_hdr[16:32]
            (chunk_size,) = struct.unpack(">I", rest_hdr[32:36])
            chunk_size = max(4096, min((chunk_size // 32) * 32, 16 * 1024 * 1024))
            _, mac_key = derive_keys(password, salt)
            mac = hmac.new(mac_key, magic + rest_hdr, hashlib.sha256)
            remaining = file_size - _HEADER_V2_LEN - _MAC_LEN
            while remaining > 0:
                if cancel_event is not None and cancel_event.is_set():
                    return False, "Проверка отменена"
                to_read = min(chunk_size, remaining)
                buf = fp.read(to_read)
                if not buf:
                    return False, "Неожиданный конец файла .kovcheg"
                mac.update(buf)
                remaining -= len(buf)
            expected_mac = fp.read(_MAC_LEN)
            if len(expected_mac) != _MAC_LEN or not hmac.compare_digest(expected_mac, mac.digest()):
                return False, "Неверный пароль или повреждённый архив .kovcheg"
            return True, "KOVCHEG2: HMAC-SHA256 подтверждён"

        if magic == MAGIC_V1:
            if file_size < _HEADER_V1_LEN:
                return False, "Файл .kovcheg повреждён (усечён заголовок KOVCHEG1)"
            rest_hdr = fp.read(_HEADER_V1_LEN - 8)
            salt = rest_hdr[0:16]
            nonce = rest_hdr[16:32]
            expected_mac = rest_hdr[32:64]
            _, mac_key = derive_keys(password, salt)
            mac = hmac.new(mac_key, magic + salt + nonce, hashlib.sha256)
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    return False, "Проверка отменена"
                buf = fp.read(CRYPTO_CHUNK_SIZE)
                if not buf:
                    break
                mac.update(buf)
            if not hmac.compare_digest(expected_mac, mac.digest()):
                return False, "Неверный пароль или повреждённый архив .kovcheg"
            return True, "KOVCHEG1 (legacy): HMAC-SHA256 подтверждён"

    return False, "Файл не является корректным архивом .kovcheg"


def decrypt_file_kovcheg(
    enc_path: Path,
    dst_path: Path,
    password: str,
    progress_cb: Callable[[int, int], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> None:
    """Authenticates and decrypts KOVCHEG2 or legacy KOVCHEG1 archive in streaming mode."""
    ok, msg = verify_kovcheg_file(enc_path, password, cancel_event=cancel_event)
    if not ok:
        raise ValueError(msg)

    file_size = enc_path.stat().st_size
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dst_path.with_name(f".{dst_path.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}")

    try:
        with enc_path.open("rb") as in_fp, tmp_path.open("wb") as out_fp:
            chmod_private(tmp_path, is_dir=False)
            magic = in_fp.read(8)
            if magic == MAGIC_V2:
                rest_hdr = in_fp.read(_HEADER_V2_LEN - 8)
                salt = rest_hdr[0:16]
                nonce = rest_hdr[16:32]
                (chunk_size,) = struct.unpack(">I", rest_hdr[32:36])
                chunk_size = max(4096, min(chunk_size, 16 * 1024 * 1024))
                remaining = file_size - _HEADER_V2_LEN - _MAC_LEN
            else:
                rest_hdr = in_fp.read(_HEADER_V1_LEN - 8)
                salt = rest_hdr[0:16]
                nonce = rest_hdr[16:32]
                chunk_size = CRYPTO_CHUNK_SIZE
                remaining = file_size - _HEADER_V1_LEN

            enc_key, _ = derive_keys(password, salt)
            total_ct = remaining
            counter = 0
            processed = 0

            while remaining > 0:
                if cancel_event is not None and cancel_event.is_set():
                    raise InterruptedError("Расшифровка отменена пользователем")
                to_read = min(chunk_size, remaining)
                ct = in_fp.read(to_read)
                if not ct:
                    break
                pt, counter = _xor_chunk(enc_key, nonce, ct, counter)
                out_fp.write(pt)
                remaining -= len(ct)
                processed += len(ct)
                if progress_cb is not None:
                    progress_cb(processed, total_ct)

        chmod_private(tmp_path, is_dir=False)
        os.replace(tmp_path, dst_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
