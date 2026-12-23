"""Command-line interface for Kovcheg (100% offline)."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from .collector import CollectConfig, run_collection, select_catalog_ids_for_preset
from .constants import APP_NAME, APP_VERSION
from .exporters import compare_installed_apps
from .radar import discover_user_projects, search_vault_archives
from .restore import RestoreConfig, run_restore, verify_bundle
from .security import get_hostname
from .utils import format_size, get_sys_key


def _cmd_collect(args: argparse.Namespace) -> int:
    password = ""
    if args.encrypt:
        password = getpass.getpass("Пароль для шифрования .kovcheg: ")
        if not password:
            print("[ERR] Пароль не может быть пустым.", file=sys.stderr)
            return 1
        confirm = getpass.getpass("Повторите пароль: ")
        if password != confirm:
            print("[ERR] Пароли не совпадают.", file=sys.stderr)
            return 1

    sys_key = get_sys_key()
    selected_ids = tuple(select_catalog_ids_for_preset(args.preset, sys_key=sys_key))
    extra_entries = tuple(
        {"id": f"cli_extra_{idx}", "name": f"Extra: {Path(p).expanduser().name}", "source_path": str(Path(p).expanduser())}
        for idx, p in enumerate(args.extra or [], start=1)
    )

    discovered_projects: tuple[dict, ...] = ()
    if args.include_projects:
        print("[*] Радар проектов: поиск локальных репозиториев...")
        discovered_projects = tuple(discover_user_projects())
        print(f"    Найдено проектов: {len(discovered_projects)}")

    extra_excludes = tuple(s.strip() for s in args.exclude.split(",") if s.strip())
    cfg = CollectConfig(
        dest_dir=Path(args.out),
        bundle_name=args.name,
        selected_ids=selected_ids,
        custom_entries=extra_entries,
        selected_projects=discovered_projects,
        max_mb=args.max_mb,
        extra_excludes=extra_excludes,
        make_zip=args.zip,
        encrypt=args.encrypt,
        password=password,
        keep_unencrypted=args.keep_unencrypted,
        export_browsers=not args.no_browsers_export,
        export_hidden=not args.no_hidden,
        include_secrets=not args.no_secrets,
        redact_env_secrets=args.redact_env,
        export_portal=not args.no_portal,
        sys_key=sys_key,
    )
    res = run_collection(cfg, log_cb=print)
    portal = res.bundle_dir / "ОТКРЫТЬ_АРХИВ.html"
    if portal.exists():
        print(f"[PORTAL] {portal}")
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    src = Path(args.source).expanduser().resolve()
    pwd = ""
    if src.is_file() and src.suffix == ".kovcheg":
        pwd = getpass.getpass("Пароль от архива .kovcheg: ")
    cfg = RestoreConfig(
        source=src,
        dry_run=args.dry_run,
        password=pwd,
        conflict_mode=args.conflict,
        allow_system_paths=args.allow_system,
    )
    run_restore(cfg, log_cb=print)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    src = Path(args.source).expanduser().resolve()
    pwd = ""
    if src.is_file() and src.suffix == ".kovcheg":
        pwd = getpass.getpass("Пароль от архива .kovcheg: ")
    ok, _ = verify_bundle(src, password=pwd, log_cb=print)
    return 0 if ok else 1


def _cmd_diff(args: argparse.Namespace) -> int:
    src = Path(args.source).expanduser().resolve()
    json_path = src if src.is_file() else (src / "06_System_Packages" / "installed_apps.json")
    if not json_path.exists():
        alt = src / "installed_apps.json"
        if alt.exists():
            json_path = alt
    if not json_path.exists():
        print(f"[ERR] installed_apps.json не найден в {src}", file=sys.stderr)
        return 1

    data = json.loads(json_path.read_text(encoding="utf-8"))
    old_apps = data.get("apps", [])
    missing, installed = compare_installed_apps(old_apps)

    print(f"// Старый ПК: {data.get('hostname')} ({data.get('source_os')})")
    print(f"Всего: {len(old_apps)} | Установлено: {len(installed)} | Осталось поставить: {len(missing)}")
    print("-" * 68)
    print(f"\n[-] Не установлено ({len(missing)}):")
    for idx, app in enumerate(missing, start=1):
        ver = f" ({app['version']})" if app.get("version") else ""
        print(f"  {idx:>3}. {app['name']}{ver}")

    if not args.missing_only:
        print(f"\n[+] Уже установлено ({len(installed)}):")
        for idx, app in enumerate(installed, start=1):
            print(f"  {idx:>3}. {app['name']}")
    return 0


def _cmd_scan_projects(args: argparse.Namespace) -> int:
    projects = discover_user_projects(extra_roots=args.roots or None, max_projects=args.limit)
    print(f"// Радар проектов — {APP_NAME} v{APP_VERSION}: найдено {len(projects)}")
    print("-" * 72)
    for idx, p in enumerate(projects, start=1):
        flags = []
        if p.get("has_env"):
            flags.append(".env")
        if p.get("git_dirty"):
            flags.append("dirty")
        if p.get("source") == "ide":
            flags.append("ide")
        badge = f" [{', '.join(flags)}]" if flags else ""
        print(f"{idx:>2}. {p['name']} ({format_size(p['size_bytes'])}){badge}")
        print(f"    {p['path']}  |  {', '.join(p.get('markers', []))}")
    return 0


def _cmd_vault_search(args: argparse.Namespace) -> int:
    vault_root = Path(args.vault).expanduser().resolve()
    if not vault_root.is_dir():
        print(f"[ERR] Папка хранилища не найдена: {vault_root}", file=sys.stderr)
        return 1
    hits = search_vault_archives(vault_root, args.query or "")
    if not hits:
        print("Совпадений не найдено.")
        return 0
    print("\n".join(hits))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kovcheg",
        description=f"{APP_NAME} v{APP_VERSION} — 100% оффлайн сбор, шифрование и перенос данных между ОС",
    )
    parser.add_argument("--version", action="store_true", help="Показать версию")
    parser.add_argument("--self-test", action="store_true", help="Выполнить оффлайн самопроверку ядра")
    sub = parser.add_subparsers(dest="cmd")

    p_col = sub.add_parser("collect", help="Собрать файлы, браузеры, ИИ-агентов и конфиги")
    p_col.add_argument(
        "--preset",
        choices=["win_to_linux", "old_life", "ai_dev", "ai", "dev", "home", "default", "all"],
        default="win_to_linux",
        help="Сценарий сбора",
    )
    p_col.add_argument("--out", default=str(Path.home() / "Kovcheg_Backups"), help="Папка назначения")
    p_col.add_argument("--name", default=f"Kovcheg_{get_hostname()}", help="Имя архива")
    p_col.add_argument("--max-mb", type=int, default=500, help="Лимит одного файла в МБ (0 = без лимита)")
    p_col.add_argument("--exclude", default="*.iso,*.dmg,*.gguf,*.safetensors", help="Маски исключений через запятую")
    p_col.add_argument("--extra", nargs="*", help="Дополнительные папки или файлы")
    p_col.add_argument("--include-projects", action="store_true", help="Включить найденные проекты из Радара")
    p_col.add_argument("--no-browsers-export", action="store_true", help="Не создавать ВСЕ_ЗАКЛАДКИ.html и ИСТОРИЯ_И_САЙТЫ.html")
    p_col.add_argument("--no-hidden", action="store_true", help="Не создавать системные снимки ОС")
    p_col.add_argument("--no-secrets", action="store_true", help="Не выгружать Wi-Fi и ENV в текстовые файлы")
    p_col.add_argument("--redact-env", action="store_true", help="Маскировать секретные токены в ПЕРЕМЕННЫЕ_СРЕДЫ.txt")
    p_col.add_argument("--no-portal", action="store_true", help="Не создавать ОТКРЫТЬ_АРХИВ.html")
    p_col.add_argument("--zip", action="store_true", help="Упаковать в .zip")
    p_col.add_argument("--encrypt", action="store_true", help="Зашифровать в .kovcheg (потоковый KOVCHEG2)")
    p_col.add_argument(
        "--keep-unencrypted",
        action="store_true",
        help="Оставить открытую папку после создания и проверки .kovcheg",
    )

    p_res = sub.add_parser("restore", help="Восстановить данные из папки или .kovcheg")
    p_res.add_argument("source", help="Путь к папке с manifest.json или файлу .kovcheg")
    p_res.add_argument("--dry-run", action="store_true", help="Предпросмотр без записи на диск")
    p_res.add_argument("--conflict", choices=["backup", "skip", "overwrite"], default="backup", help="Поведение при конфликте файлов")
    p_res.add_argument("--allow-system", action="store_true", help="Разрешить запись вне домашнего каталога")

    p_ver = sub.add_parser("verify", help="Проверить целостность архива (SHA-256 / HMAC .kovcheg)")
    p_ver.add_argument("source", help="Путь к папке архива или файлу .kovcheg")

    p_diff = sub.add_parser("diff", help="Сверить установленные программы со старым ПК")
    p_diff.add_argument("source", help="Папка архива или файл installed_apps.json")
    p_diff.add_argument("--missing-only", action="store_true", help="Показать только отсутствующие программы")

    p_proj = sub.add_parser("scan-projects", help="Найти локальные проекты (Cursor, VS Code, Git)")
    p_proj.add_argument("--roots", nargs="*", help="Дополнительные папки для поиска")
    p_proj.add_argument("--limit", type=int, default=80, help="Максимум проектов")

    p_vault = sub.add_parser("vault-search", help="Поиск по папке с несколькими архивами Ковчег")
    p_vault.add_argument("vault", help="Папка хранилища с архивами")
    p_vault.add_argument("query", nargs="?", default="", help="Поисковый запрос")

    return parser


def run_cli(argv: list[str]) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.version:
        print(f"kovcheg {APP_VERSION}")
        return 0

    if args.self_test:
        return run_self_test()

    if args.cmd == "collect":
        return _cmd_collect(args)
    if args.cmd == "restore":
        return _cmd_restore(args)
    if args.cmd == "verify":
        return _cmd_verify(args)
    if args.cmd == "diff":
        return _cmd_diff(args)
    if args.cmd == "scan-projects":
        return _cmd_scan_projects(args)
    if args.cmd == "vault-search":
        return _cmd_vault_search(args)

    parser.print_help()
    return 0


def run_self_test() -> int:
    """Quick offline sanity test suitable for CI frozen binary verification."""
    from .crypto import decrypt_file_kovcheg, encrypt_file_kovcheg
    from .security import secure_temp_dir

    with secure_temp_dir("kovcheg_selftest_") as tmp:
        src = tmp / "sample.bin"
        enc = tmp / "sample.kovcheg"
        dec = tmp / "sample.out"
        payload = b"kovcheg-offline-self-test-payload" * 128
        src.write_bytes(payload)
        encrypt_file_kovcheg(src, enc, "test-pass-42")
        ok, msg = verify_kovcheg_file_check(enc, "test-pass-42")
        if not ok:
            print(f"[FAIL] {msg}", file=sys.stderr)
            return 1
        decrypt_file_kovcheg(enc, dec, "test-pass-42")
        if dec.read_bytes() != payload:
            print("[FAIL] Decrypted payload mismatch", file=sys.stderr)
            return 1
    print(f"[OK] kovcheg v{APP_VERSION} self-test passed (offline)")
    return 0


def verify_kovcheg_file_check(enc: Path, password: str) -> tuple[bool, str]:
    from .crypto import verify_kovcheg_file

    return verify_kovcheg_file(enc, password)
