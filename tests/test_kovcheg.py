"""Comprehensive unit tests for Kovcheg core, crypto, security, restore, and offline guarantees."""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
import os
import platform
import sqlite3
import stat
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from kovcheg.catalog import CATALOG, CATALOG_BY_ID
from kovcheg.cli import run_cli
from kovcheg.collector import CollectConfig, copy_path_into_bundle, dedupe_name, run_collection, select_catalog_ids_for_preset
from kovcheg.constants import CATEGORY_LABELS, HEAVY_EXCLUDES, MAGIC_V1, MAGIC_V2, PRESET_IDS
from kovcheg.crypto import decrypt_file_kovcheg, derive_keys, encrypt_file_kovcheg, verify_kovcheg_file
from kovcheg.exporters import export_hidden_treasures, export_time_capsule_portal
from kovcheg.radar import search_vault_archives
from kovcheg.restore import RestoreConfig, run_restore, verify_bundle
from kovcheg.security import (
    apply_private_tree_permissions,
    copy_sqlite_with_wal,
    file_uri_to_path,
    is_safe_restore_target,
    safe_extract_zip,
    safe_join,
    sanitize_filename,
    secure_temp_dir,
)
from kovcheg.ui.theme import THEME_ORDER, THEMES
from kovcheg.utils import is_excluded

REPO_ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_NETWORK_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "http",
        "requests",
        "ssl",
        "ftplib",
        "smtplib",
        "poplib",
        "imaplib",
        "telnetlib",
        "xmlrpc",
        "aiohttp",
        "httpx",
        "websockets",
        "paramiko",
    }
)


class TestOfflineAndDesignCompliance(unittest.TestCase):
    def test_zero_network_imports_in_package_and_launcher(self) -> None:
        py_files = list((REPO_ROOT / "kovcheg").rglob("*.py")) + list((REPO_ROOT / "desktop").rglob("*.py"))
        self.assertGreater(len(py_files), 5)
        for py_file in py_files:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NETWORK_MODULES, f"Forbidden import {top!r} in {py_file}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NETWORK_MODULES, f"Forbidden import {top!r} in {py_file}")

    def test_matte_monochrome_theme_tokens(self) -> None:
        self.assertEqual(THEME_ORDER, ("dark", "light"))
        self.assertEqual(set(THEMES.keys()), {"dark", "light"})
        self.assertEqual(THEMES["dark"]["BG_CANVAS"], "#131416")
        self.assertEqual(THEMES["dark"]["BG_SURFACE"], "#181A1D")
        self.assertEqual(THEMES["dark"]["TEXT_PRIMARY"], "#F2F2F4")
        self.assertEqual(THEMES["light"]["BG_CANVAS"], "#F7F7F8")
        self.assertEqual(THEMES["light"]["BG_SURFACE"], "#FFFFFF")
        self.assertEqual(THEMES["light"]["TEXT_PRIMARY"], "#131416")
        for mode, tokens in THEMES.items():
            for k, val in tokens.items():
                self.assertNotEqual(val.lower(), "#000000", f"Pure black forbidden in {mode}.{k}")
                self.assertNotEqual(val.lower(), "#00ff41", f"Matrix green forbidden in {mode}.{k}")


class TestCatalogAndExclusions(unittest.TestCase):
    def test_catalog_and_presets_integrity(self) -> None:
        ids = [item["id"] for item in CATALOG]
        self.assertEqual(len(ids), len(set(ids)), "Duplicate IDs in CATALOG")
        for item in CATALOG:
            self.assertIn(item["category"], CATEGORY_LABELS)
        for preset_name, preset_set in PRESET_IDS.items():
            missing = preset_set - set(CATALOG_BY_ID.keys())
            self.assertEqual(missing, set(), f"Preset {preset_name} contains unknown IDs: {missing}")
        for os_key in ("windows", "darwin", "linux"):
            for preset in ("win_to_linux", "old_life", "ai_dev", "home", "default"):
                chosen = select_catalog_ids_for_preset(preset, sys_key=os_key)
                self.assertGreater(len(chosen), 0)

    def test_is_excluded_handles_nested_subpaths(self) -> None:
        patterns = list(HEAVY_EXCLUDES) + [
            "Service Worker/CacheStorage",
            "globalStorage/state.vscdb.backup",
            "models/blobs",
            "*.tmp",
        ]
        self.assertTrue(is_excluded("repo/.git/objects/ab/cdef123", patterns))
        self.assertTrue(is_excluded(".git/objects/pack/idx", patterns))
        self.assertTrue(is_excluded("Default/Service Worker/CacheStorage/001/data", patterns))
        self.assertTrue(is_excluded("User/globalStorage/state.vscdb.backup", patterns))
        self.assertTrue(is_excluded("models/blobs/sha256-deadbeef", patterns))
        self.assertTrue(is_excluded("src/node_modules/react/index.js", patterns))
        self.assertTrue(is_excluded("docs/draft.tmp", patterns))
        self.assertFalse(is_excluded("src/app/main.py", patterns))
        self.assertFalse(is_excluded("User/globalStorage/state.vscdb", patterns))
        self.assertFalse(is_excluded(".git/config", patterns))


class TestCryptoStreamingAndCompat(unittest.TestCase):
    def test_kovcheg2_multichunk_roundtrip_and_tamper_detection(self) -> None:
        with secure_temp_dir("kovcheg_test_crypto_") as tmp:
            src = tmp / "plain.bin"
            enc = tmp / "archive.kovcheg"
            dec = tmp / "decrypted.bin"
            payload = os.urandom(25_000)  # spans >6 chunks at 4096 bytes
            src.write_bytes(payload)

            encrypt_file_kovcheg(src, enc, "s3cr3t-pass", chunk_size=4096)
            self.assertTrue(enc.read_bytes().startswith(MAGIC_V2))
            if platform.system().lower() != "windows":
                mode = stat.S_IMODE(enc.stat().st_mode)
                self.assertEqual(mode, 0o600)

            ok, msg = verify_kovcheg_file(enc, "s3cr3t-pass")
            self.assertTrue(ok, msg)
            ok_bad, _ = verify_kovcheg_file(enc, "wrong-pass")
            self.assertFalse(ok_bad)

            decrypt_file_kovcheg(enc, dec, "s3cr3t-pass")
            self.assertEqual(dec.read_bytes(), payload)

            # Flip 1 bit in ciphertext -> decrypt must reject and not produce output
            tampered = bytearray(enc.read_bytes())
            tampered[80] ^= 0x01
            enc_bad = tmp / "tampered.kovcheg"
            enc_bad.write_bytes(bytes(tampered))
            dec_bad = tmp / "should_not_exist.bin"
            with self.assertRaises(ValueError):
                decrypt_file_kovcheg(enc_bad, dec_bad, "s3cr3t-pass")
            self.assertFalse(dec_bad.exists())

    def test_legacy_kovcheg1_decrypt_compatibility(self) -> None:
        with secure_temp_dir("kovcheg_test_v1_") as tmp:
            plaintext = b"legacy kovcheg v1 archive data 1234567890" * 50
            password = "legacy-password"
            salt = os.urandom(16)
            nonce = os.urandom(16)
            enc_key, mac_key = derive_keys(password, salt)

            # Build KOVCHEG1 blob using original byte-wise CTR construction
            out = bytearray(len(plaintext))
            counter, offset = 0, 0
            while offset < len(plaintext):
                block = hashlib.sha256(enc_key + nonce + counter.to_bytes(8, "big")).digest()
                clen = min(32, len(plaintext) - offset)
                for i in range(clen):
                    out[offset + i] = plaintext[offset + i] ^ block[i]
                offset += clen
                counter += 1
            ct = bytes(out)
            mac = hmac.new(mac_key, MAGIC_V1 + salt + nonce + ct, hashlib.sha256).digest()
            v1_file = tmp / "old.kovcheg"
            v1_file.write_bytes(MAGIC_V1 + salt + nonce + mac + ct)

            ok, _ = verify_kovcheg_file(v1_file, password)
            self.assertTrue(ok)
            dec = tmp / "old.out"
            decrypt_file_kovcheg(v1_file, dec, password)
            self.assertEqual(dec.read_bytes(), plaintext)

    def test_encrypt_cancellation(self) -> None:
        with secure_temp_dir("kovcheg_test_cancel_") as tmp:
            src = tmp / "data.bin"
            enc = tmp / "out.kovcheg"
            src.write_bytes(b"A" * 16384)
            ev = threading.Event()
            ev.set()
            with self.assertRaises(InterruptedError):
                encrypt_file_kovcheg(src, enc, "pw", chunk_size=4096, cancel_event=ev)
            self.assertFalse(enc.exists())


class TestSecurityGuards(unittest.TestCase):
    def test_sanitize_filename(self) -> None:
        self.assertEqual(sanitize_filename("../../evil/path"), "evil_path")
        self.assertEqual(sanitize_filename("CON", fallback="safe"), "safe")
        self.assertEqual(sanitize_filename("   ...  ", fallback="safe"), "safe")
        self.assertEqual(sanitize_filename("My_Backup-2026"), "My_Backup-2026")

    def test_safe_join_blocks_traversal_and_symlinks(self) -> None:
        with secure_temp_dir("kovcheg_sj_") as tmp:
            self.assertEqual(safe_join(tmp, "a/b/c.txt"), (tmp / "a/b/c.txt").resolve())
            for bad in ("../escape.txt", "a/../../escape.txt", "/etc/passwd", "C:\\Windows\\win.ini", "bad\x00name"):
                with self.assertRaises(ValueError):
                    safe_join(tmp, bad)
            if platform.system().lower() != "windows":
                outside = Path(tempfile.gettempdir())
                link = tmp / "escape_link"
                link.symlink_to(outside)
                with self.assertRaises(ValueError):
                    safe_join(tmp, "escape_link/file.txt")

    def test_safe_extract_zip_blocks_zip_slip_and_symlinks(self) -> None:
        with secure_temp_dir("kovcheg_zip_") as tmp:
            slip_zip = tmp / "slip.zip"
            with zipfile.ZipFile(slip_zip, "w") as zf:
                zf.writestr("../../pwned.txt", "evil")
            with self.assertRaises(ValueError):
                safe_extract_zip(slip_zip, tmp / "out1")

            sym_zip = tmp / "symlink.zip"
            with zipfile.ZipFile(sym_zip, "w") as zf:
                zi = zipfile.ZipInfo("evil_link")
                zi.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(zi, "/etc/passwd")
            with self.assertRaises(ValueError):
                safe_extract_zip(sym_zip, tmp / "out2")

            dot_zip = tmp / "dot.zip"
            with zipfile.ZipFile(dot_zip, "w") as zf:
                zf.writestr("./", "")
                zf.writestr("./ok.txt", "ok")
            out3 = safe_extract_zip(dot_zip, tmp / "out3")
            self.assertEqual((out3 / "ok.txt").read_text(encoding="utf-8"), "ok")

    def test_is_safe_restore_target(self) -> None:
        ok_home_child, _ = is_safe_restore_target(Path.home() / "Documents" / "file.txt")
        self.assertTrue(ok_home_child)
        ok_home_root, _ = is_safe_restore_target(Path.home())
        self.assertFalse(ok_home_root)
        if platform.system().lower() != "windows":
            ok_etc, _ = is_safe_restore_target(Path("/etc/hosts"))
            self.assertFalse(ok_etc)
            ok_root, _ = is_safe_restore_target(Path("/"))
            self.assertFalse(ok_root)

    def test_file_uri_to_path(self) -> None:
        p_lin = file_uri_to_path("file:///home/user/My%20Projects/%D0%9A%D0%BE%D0%B4", is_windows=False)
        self.assertEqual(p_lin, Path("/home/user/My Projects/Код"))
        p_win = file_uri_to_path("file:///C:/Users/Dev/My%20App", is_windows=True)
        self.assertEqual(str(p_win).replace("\\", "/"), "C:/Users/Dev/My App")
        self.assertIsNone(file_uri_to_path("https://example.com"))

    def test_sqlite_wal_copy_and_temp_cleanup(self) -> None:
        created_dir: Path | None = None
        with secure_temp_dir("kovcheg_wal_") as tmp:
            created_dir = tmp
            db_path = tmp / "test.sqlite"
            conn = sqlite3.connect(str(db_path))
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("CREATE TABLE t (v TEXT);")
            conn.execute("INSERT INTO t VALUES ('wal-row');")
            conn.commit()
            try:
                with secure_temp_dir("kovcheg_wal_copy_") as ctmp:
                    copied = copy_sqlite_with_wal(db_path, ctmp)
                    c2 = sqlite3.connect(str(copied))
                    rows = c2.execute("SELECT v FROM t").fetchall()
                    c2.close()
                    self.assertEqual(rows, [("wal-row",)])
            finally:
                conn.close()
        self.assertIsNotNone(created_dir)
        assert created_dir is not None
        self.assertFalse(created_dir.exists())


class TestEndToEndCollectVerifyRestore(unittest.TestCase):
    def test_dedupe_name(self) -> None:
        used: set[str] = set()
        self.assertEqual(dedupe_name("app", used), "app")
        self.assertEqual(dedupe_name("App", used), "App_2")
        self.assertEqual(dedupe_name("app", used), "app_3")

    def test_copy_skips_symlinks_and_bundle_recursion(self) -> None:
        with secure_temp_dir("kovcheg_copy_") as tmp:
            src = tmp / "src"
            src.mkdir()
            (src / "good.txt").write_text("hello", encoding="utf-8")
            (src / "node_modules").mkdir()
            (src / "node_modules" / "skip.js").write_text("x", encoding="utf-8")
            outside = tmp / "secret.txt"
            outside.write_text("top-secret", encoding="utf-8")
            if platform.system().lower() != "windows":
                (src / "link.txt").symlink_to(outside)

            bundle = tmp / "bundle"
            bundle.mkdir()
            fc, bc, shas, skipped = copy_path_into_bundle(
                src=src,
                dst=bundle / "out",
                excludes=list(HEAVY_EXCLUDES),
                bundle_resolved=bundle.resolve(),
            )
            self.assertEqual(fc, 1)
            self.assertGreater(bc, 0)
            self.assertIn("good.txt", shas)
            self.assertFalse((bundle / "out" / "link.txt").exists())
            self.assertFalse((bundle / "out" / "node_modules").exists())
            if platform.system().lower() != "windows":
                self.assertEqual(skipped, 1)

    def test_full_collect_encrypt_verify_restore_cycle(self) -> None:
        with secure_temp_dir("kovcheg_e2e_") as tmp:
            fake_home = tmp / "fake_home"
            fake_home.mkdir()
            proj_a = fake_home / "src_a" / "app"
            proj_b = fake_home / "src_b" / "app"
            proj_a.mkdir(parents=True)
            proj_b.mkdir(parents=True)
            (proj_a / "main.py").write_text("print('A')\n", encoding="utf-8")
            (proj_b / "main.py").write_text("print('B')\n", encoding="utf-8")

            dest = tmp / "backups"
            cfg = CollectConfig(
                dest_dir=dest,
                bundle_name="../Evil..Name",
                selected_ids=(),
                custom_entries=(
                    {"id": "c1", "name": "App A", "source_path": str(proj_a)},
                    {"id": "c2", "name": "App B", "source_path": str(proj_b)},
                ),
                make_zip=True,
                encrypt=True,
                password="vault-password-2026",
                keep_unencrypted=True,
                export_browsers=False,
                export_hidden=False,
                export_portal=True,
            )
            res = run_collection(cfg)
            self.assertFalse(res.cancelled)
            self.assertEqual(res.total_files, 2)
            self.assertIsNotNone(res.archive_path)
            assert res.archive_path is not None
            self.assertTrue(res.archive_path.is_file())
            self.assertEqual(res.bundle_dir.parent, dest.resolve())

            # Check deduplication of colliding folder names
            self.assertTrue((res.bundle_dir / "07_Custom" / "app" / "main.py").is_file())
            self.assertTrue((res.bundle_dir / "07_Custom" / "app_2" / "main.py").is_file())

            # Check HTML portal follows matte monochrome 0ch00mexe design system
            portal_html = (res.bundle_dir / "ОТКРЫТЬ_АРХИВ.html").read_text(encoding="utf-8")
            self.assertIn("#131416", portal_html)
            self.assertIn("#F7F7F8", portal_html)
            self.assertIn("0ch00mexe // EOF", portal_html)
            self.assertNotIn("#00ff41", portal_html.lower())
            self.assertNotIn("Матрица", portal_html)

            # Verify folder & encrypted archive
            ok_folder, info_f = verify_bundle(res.bundle_dir)
            self.assertTrue(ok_folder, info_f)
            self.assertEqual(info_f["checked"], 2)

            ok_enc, _ = verify_bundle(res.archive_path, password="vault-password-2026")
            self.assertTrue(ok_enc)

            # Tamper a file inside folder -> verify must fail
            (res.bundle_dir / "07_Custom" / "app" / "main.py").write_text("CORRUPTED", encoding="utf-8")
            ok_tampered, info_t = verify_bundle(res.bundle_dir)
            self.assertFalse(ok_tampered)
            self.assertEqual(len(info_t["mismatched"]), 1)

            # Vault search finds collected entries
            hits = search_vault_archives(dest, "app")
            self.assertTrue(any("App A" in line for line in hits))

            # Restore from encrypted .kovcheg with conflict backup
            (proj_a / "main.py").write_text("NEW_CONTENT", encoding="utf-8")
            with mock.patch("pathlib.Path.home", return_value=fake_home):
                rcfg = RestoreConfig(
                    source=res.archive_path,
                    dry_run=False,
                    password="vault-password-2026",
                    conflict_mode="backup",
                )
                rstat = run_restore(rcfg)
            self.assertEqual(rstat["restored_files"], 2)
            self.assertEqual((proj_a / "main.py").read_text(encoding="utf-8"), "print('A')\n")
            self.assertEqual((proj_a / "main.py.kovcheg.bak").read_text(encoding="utf-8"), "NEW_CONTENT")

    def test_private_ssh_permissions(self) -> None:
        if platform.system().lower() == "windows":
            self.skipTest("POSIX permissions test")
        with secure_temp_dir("kovcheg_perm_") as tmp:
            ssh_dir = tmp / ".ssh"
            ssh_dir.mkdir()
            priv = ssh_dir / "id_ed25519"
            pub = ssh_dir / "id_ed25519.pub"
            priv.write_text("PRIVATE", encoding="utf-8")
            pub.write_text("PUBLIC", encoding="utf-8")
            os.chmod(priv, 0o644)
            os.chmod(pub, 0o600)
            apply_private_tree_permissions(ssh_dir, ssh_aware=True)
            self.assertEqual(stat.S_IMODE(ssh_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(priv.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(pub.stat().st_mode), 0o644)

    def test_env_redaction_option(self) -> None:
        with secure_temp_dir("kovcheg_env_") as tmp:
            with (
                mock.patch("kovcheg.exporters.get_sys_key", return_value="linux"),
                mock.patch.dict(os.environ, {"KOVCHEG_TEST_API_KEY": "super-secret-value", "KOVCHEG_PLAIN": "ok"}),
            ):
                exported = export_hidden_treasures(tmp, include_secrets=True, redact_env_secrets=True)
            self.assertIn("03_Keys_And_Shell/ПЕРЕМЕННЫЕ_СРЕДЫ.txt", exported)
            txt = (tmp / "03_Keys_And_Shell" / "ПЕРЕМЕННЫЕ_СРЕДЫ.txt").read_text(encoding="utf-8")
            self.assertIn("KOVCHEG_TEST_API_KEY=<REDACTED>", txt)
            self.assertNotIn("super-secret-value", txt)
            self.assertIn("KOVCHEG_PLAIN=ok", txt)

    def test_cli_version_and_self_test(self) -> None:
        self.assertEqual(run_cli(["--version"]), 0)
        self.assertEqual(run_cli(["--self-test"]), 0)

    def test_encrypt_removes_plaintext_bundle_by_default(self) -> None:
        with secure_temp_dir("kovcheg_wipe_") as tmp:
            src_dir = tmp / "docs"
            src_dir.mkdir()
            (src_dir / "note.txt").write_text("secret note", encoding="utf-8")
            dest = tmp / "out"
            cfg = CollectConfig(
                dest_dir=dest,
                bundle_name="EncryptedOnly",
                selected_ids=(),
                custom_entries=({"id": "c1", "name": "Docs", "source_path": str(src_dir)},),
                make_zip=True,
                encrypt=True,
                password="strong-password-401",
                export_browsers=False,
                export_hidden=False,
                export_portal=False,
            )
            res = run_collection(cfg)
            self.assertIsNotNone(res.archive_path)
            assert res.archive_path is not None
            self.assertTrue(res.archive_path.is_file())
            self.assertFalse(res.bundle_dir.exists(), "Plaintext folder must be removed after encrypted archive verify")
            ok, _ = verify_bundle(res.archive_path, password="strong-password-401")
            self.assertTrue(ok)

    def test_copy_skips_fifo_named_pipe_without_blocking(self) -> None:
        if platform.system().lower() == "windows" or not hasattr(os, "mkfifo"):
            self.skipTest("POSIX FIFO test")
        with secure_temp_dir("kovcheg_fifo_") as tmp:
            src = tmp / "src"
            src.mkdir()
            (src / "regular.txt").write_text("ok", encoding="utf-8")
            os.mkfifo(src / "hanging_pipe")
            bundle = tmp / "bundle"
            bundle.mkdir()
            fc, _, shas, _ = copy_path_into_bundle(
                src=src,
                dst=bundle / "out",
                excludes=[],
                bundle_resolved=bundle.resolve(),
            )
            self.assertEqual(fc, 1)
            self.assertIn("regular.txt", shas)
            self.assertFalse((bundle / "out" / "hanging_pipe").exists())

    def test_cross_os_shell_rc_restore_redirects_safely(self) -> None:
        with secure_temp_dir("kovcheg_cross_shell_") as tmp:
            fake_home = tmp / "home"
            fake_home.mkdir()
            bundle = tmp / "bundle"
            (bundle / "03_Keys_And_Shell" / "terminal").mkdir(parents=True)
            (bundle / "03_Keys_And_Shell" / "terminal" / ".bashrc").write_text("export FOO=1\n", encoding="utf-8")
            manifest = {
                "schema_version": "4.0.1",
                "bundle_name": "LinuxBox",
                "source_os": "Linux 6.12",
                "entries": [
                    {
                        "id": "shell_rc:.bashrc",
                        "catalog_id": "shell_rc",
                        "name": "Профили оболочки (.bashrc)",
                        "bundle_path": "03_Keys_And_Shell/terminal/.bashrc",
                        "source_path": "~/.bashrc",
                        "target_restore_path": "~/.bashrc",
                        "status": "collected",
                    }
                ],
            }
            (bundle / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            with (
                mock.patch("pathlib.Path.home", return_value=fake_home),
                mock.patch("kovcheg.restore.get_sys_key", return_value="windows"),
            ):
                rstat = run_restore(RestoreConfig(source=bundle, dry_run=False))
            self.assertEqual(rstat["restored_files"], 1)
            redirected = fake_home / "Kovcheg_Restored_Shell" / ".bashrc"
            self.assertTrue(redirected.is_file())
            self.assertEqual(redirected.read_text(encoding="utf-8"), "export FOO=1\n")


if __name__ == "__main__":
    unittest.main()
