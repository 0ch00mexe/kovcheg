"""Core constants, presets, and exclusion rules for Kovcheg."""

from __future__ import annotations

APP_NAME = "Ковчег"
APP_SLUG = "kovcheg"
APP_VERSION = "4.0.1"

MAGIC_V1 = b"KOVCHEG1"
MAGIC_V2 = b"KOVCHEG2"
CRYPTO_CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming chunks
PBKDF2_ITERATIONS = 200_000

HEAVY_EXCLUDES: tuple[str, ...] = (
    "node_modules",
    ".git/objects",
    "__pycache__",
    ".venv",
    "venv",
    "target",
    ".next",
    ".nuxt",
    "Cache",
    "Code Cache",
    "GPUCache",
    "ShaderCache",
    "GrShaderCache",
    ".DS_Store",
    "Thumbs.db",
)

CATEGORY_LABELS: dict[str, str] = {
    "all": "Все",
    "ai": "Нейросети и ИИ",
    "browsers": "Браузеры",
    "personal": "Личные файлы",
    "keys": "Ключи и терминал",
    "devtools": "Редакторы и код",
    "apps": "Софт и заметки",
}

PRESET_LABELS: dict[str, str] = {
    "win_to_linux": "Windows → Linux",
    "old_life": "Архив системы",
    "ai_dev": "ИИ и код",
    "home": "Дом и работа",
}

# Single source of truth for presets shared between GUI and CLI.
PRESET_IDS: dict[str, frozenset[str]] = {
    "win_to_linux": frozenset(
        {
            "documents",
            "desktop",
            "downloads",
            "pictures",
            "saved_games",
            "chrome",
            "firefox",
            "edge",
            "brave",
            "yandex",
            "opera",
            "vivaldi",
            "zen_browser",
            "codex_cli",
            "cursor_ai",
            "cursor_dotdir",
            "claude_code",
            "claude_desktop",
            "gemini_cli",
            "windsurf_ai",
            "lm_studio",
            "ollama_meta",
            "local_ai_clients",
            "ssh",
            "gnupg",
            "gitconfig",
            "shell_rc",
            "shell_history",
            "aws_cli",
            "docker_config",
            "vpn_configs",
            "hosts_file",
            "npm_pip_rc",
            "rclone_cfg",
            "wsl_config",
            "vscode",
            "jetbrains",
            "obsidian",
            "postman",
            "dbeaver",
            "telegram",
            "discord",
            "thunderbird",
            "obs",
            "sticky_notes",
            "steam_userdata",
            "fonts",
        }
    ),
    "ai_dev": frozenset(
        {
            "documents",
            "desktop",
            "downloads",
            "chrome",
            "firefox",
            "brave",
            "zen_browser",
            "codex_cli",
            "cursor_ai",
            "cursor_dotdir",
            "claude_code",
            "claude_desktop",
            "gemini_cli",
            "windsurf_ai",
            "lm_studio",
            "ollama_meta",
            "local_ai_clients",
            "ssh",
            "gnupg",
            "gitconfig",
            "shell_rc",
            "shell_history",
            "linux_local_bin",
            "cloud_cli",
            "docker_config",
            "vpn_configs",
            "hosts_file",
            "npm_pip_rc",
            "aws_cli",
            "wsl_config",
            "rclone_cfg",
            "vscode",
            "jetbrains",
            "nvim",
            "obsidian",
            "postman",
            "termius",
            "dbeaver",
            "telegram",
            "fonts",
        }
    ),
    "home": frozenset(
        {
            "documents",
            "desktop",
            "downloads",
            "pictures",
            "chrome",
            "firefox",
            "yandex",
            "edge",
            "sticky_notes",
            "telegram",
            "discord",
            "fonts",
        }
    ),
}

# System-level catalog items that must never overwrite OS files automatically on restore.
PROTECTED_RESTORE_IDS: frozenset[str] = frozenset({"hosts_file"})

# Shell configs/histories that are OS-specific and must not overwrite foreign OS configs on cross-OS restore.
OS_SPECIFIC_SHELL_IDS: frozenset[str] = frozenset({"shell_rc", "shell_history"})

SENSITIVE_ENV_TOKENS: tuple[str, ...] = (
    "KEY",
    "TOKEN",
    "SECRET",
    "PASS",
    "PWD",
    "AUTH",
    "CREDENTIAL",
    "PRIVATE",
    "COOKIE",
    "SESSION",
)
