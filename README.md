<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./.github/assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./.github/assets/banner-light.svg">
  <img alt="Ковчег v4.0 — 100% оффлайн-архив и перенос систем" src="./.github/assets/banner-dark.svg" width="100%">
</picture>

<p>
  <a href="https://github.com/0ch00mexe/kovcheg/releases/latest"><strong>Скачать v4.0 (Releases)</strong></a>
  &nbsp;·&nbsp;
  <a href="#features">Возможности</a>
  &nbsp;·&nbsp;
  <a href="#structure">Структура архива</a>
  &nbsp;·&nbsp;
  <a href="#cli">CLI</a>
  &nbsp;·&nbsp;
  <a href="#security">Безопасность</a>
  &nbsp;·&nbsp;
  <a href="#dev">Разработка</a>
</p>

</div>

```text
project   Ковчег (Kovcheg) v4.0
mode      100% offline / local-first / zero-network
crypto    KOVCHEG2 streaming (PBKDF2-HMAC-SHA256 + Encrypt-then-MAC)
os        Windows 10/11, macOS, Linux
```

Автономная настольная и консольная утилита для переезда между ОС (`Windows ↔ Linux / macOS`), переустановки системы и создания долговечного оффлайн-архива старых машин. Собирает личные файлы, профили и закладки браузеров, ключи SSH/GPG/VPN, конфиги и чаты ИИ-агентов, локальные проекты и списки установленных программ. Работает строго локально, без интернета, облаков и сторонних зависимостей.

<a id="download"></a>
### `// загрузка`

Готовые автономные бинарники (GUI и CLI в одном файле) находятся в [Releases](https://github.com/0ch00mexe/kovcheg/releases/latest) — установка Python не требуется.

| Система | Файл в Releases | Запуск |
| :--- | :--- | :--- |
| **Windows 10 / 11** | `Kovcheg-Windows.exe` | Запустите файл для GUI или вызовите из терминала с аргументами (`collect`, `restore`, `verify`). |
| **macOS** | `Kovcheg-macOS.zip` | Распакуйте архив и откройте `Kovcheg-macOS.app`. |
| **Linux** | `Kovcheg-Linux` | `chmod +x Kovcheg-Linux && ./Kovcheg-Linux`. |

К каждому релизу прикладываются контрольные суммы `SHA256SUMS.txt`.

<a id="features"></a>
### `// возможности`

**Интерфейс и автономные порталы**
- Матовый монохромный интерфейс в двух темах: тёмная (`#131416`) и светлая (`#F7F7F8`), переключение кнопкой `◐` в верхней панели.
- В корне каждого архива создаётся автономный HTML-портал `ОТКРЫТЬ_АРХИВ.html` с живым поиском по разделам, проектам, чек-листу программ (`МОИ_ПРОГРАММЫ.html`), закладкам (`ВСЕ_ЗАКЛАДКИ.html`) и истории (`ИСТОРИЯ_И_САЙТЫ.html`).
- Потокобезопасная архитектура без зависаний UI, с кнопкой остановки длительных операций.

**Сбор данных и переезд между ОС**
- **Браузеры:** Chrome, Firefox, Edge, Brave, Яндекс Браузер, Opera/GX, Vivaldi, Zen Browser, Safari — копирование профилей с WAL-безопасным экспортом универсального Netscape HTML (`ВСЕ_ЗАКЛАДКИ.html`) и топа сайтов.
- **Нейросети и ИИ-агенты:** OpenAI Codex (`~/.codex`), Cursor IDE (чаты и `~/.cursor`), Claude Code (`~/.claude`), Claude Desktop, Gemini CLI (`~/.gemini`), Windsurf, LM Studio (чаты без весов `.gguf`), Ollama (список моделей без `blobs`), Cherry Studio.
- **Ключи и окружение:** `~/.ssh`, `~/.gnupg`, `.gitconfig`, профили и истории `PowerShell / Bash / Zsh / Fish`, `~/.local/bin`, OpenVPN, AWS CLI, Docker, Kubernetes, Rclone, `.npmrc`, снимок `/etc` на Linux, Записки Windows (Sticky Notes), пароли Wi-Fi и переменные среды (с опцией маскирования секретов `<REDACTED>`).
- **Радар проектов:** автоматический поиск локальных репозиториев через историю Cursor / VS Code и сканирование дисков с пометкой `.env` и незакоммиченных изменений (`GIT_OPTIONAL_LOCKS=0`), пропуск `node_modules`, `.venv`, `target`, `.git/objects`.
- **Multi-PC Vault и сверка программ:** единый поиск сразу по нескольким старым архивам (Windows + Linux + macOS) и сравнение списка установленных программ с текущей ОС.

**Шифрование и проверка целостности**
- **Потоковый формат `KOVCHEG2`:** шифрование архивов любого размера с постоянным потреблением памяти (~3 МБ RAM), PBKDF2-HMAC-SHA256 (200 000 итераций) и Encrypt-then-MAC (`HMAC-SHA256`). После проверки шифроархива промежуточная открытая папка автоматически удаляется (при необходимости можно оставить флагом `--keep-unencrypted`). Поддерживается обратная совместимость расшифровки архивов `KOVCHEG1`.
- **Верификация (`verify`):** проверка подписи `.kovcheg` без распаковки и сверка SHA-256 всех учтённых файлов архива.
- **Безопасное восстановление (`restore`):** автоперевод путей `Windows ↔ Linux / macOS`, резервные копии перезаписываемых файлов (`*.kovcheg.bak`), защита системного `hosts`, автоматическое выставление прав `0o700` / `0o600` для приватных SSH/GPG-ключей (`0o644` для `.pub`).

> При переезде `Windows → Linux` пароли браузеров на базе Chromium (Chrome, Edge, Brave, Яндекс) привязаны к Windows DPAPI — перед переустановкой экспортируйте их в CSV через настройки менеджера паролей браузера. В Firefox (`key4.db` + `logins.json`) пароли переносятся автоматически.

<a id="structure"></a>
### `// структура архива`

```text
Kovcheg_<hostname>_YYYY-MM-DD_HHMMSS/
├── ОТКРЫТЬ_АРХИВ.html          ← автономный оффлайн-портал с поиском
├── manifest.json               ← метаданные, пути восстановления и SHA-256
├── 01_Personal/                ← Documents, Desktop, Downloads, Pictures
├── 02_Browsers/                ← профили + ВСЕ_ЗАКЛАДКИ.html + ИСТОРИЯ_И_САЙТЫ.html
├── 03_Keys_And_Shell/          ← SSH, GPG, Git, оболочки, VPN, Wi-Fi, ENV (0o600)
├── 04_IDE_And_Tools/           ← VS Code (+ extensions), JetBrains, Neovim, Obsidian
├── 05_Apps/                    ← Telegram (tdata), Discord, OBS, Sticky Notes, шрифты
├── 06_System_Packages/         ← МОИ_ПРОГРАММЫ.html, installed_apps.json, apt/pacman/brew/winget
├── 07_Custom/                  ← дополнительные пользовательские папки
├── 08_AI_And_Agents/           ← Codex, Cursor, Claude, Gemini, LM Studio, Ollama
└── 09_Projects/                ← локальные репозитории из Радара проектов
```

<a id="cli"></a>
### `// cli`

Один и тот же исполняемый файл работает и как GUI (без аргументов), и как CLI:

```bash
# Графический интерфейс
python3 -m kovcheg

# Сбор для переезда Windows -> Linux с проектами и потоковым шифрованием .kovcheg
python3 -m kovcheg collect --preset win_to_linux --include-projects --zip --encrypt

# Сбор с маскированием секретных переменных среды
python3 -m kovcheg collect --preset ai_dev --redact-env --out ~/Kovcheg_Backups

# Проверка целостности папки архива или файла .kovcheg
python3 -m kovcheg verify ~/Kovcheg_Backups/Kovcheg_PC_2026-12-15.zip.kovcheg

# Восстановление (сначала предпросмотр --dry-run, при записи создаются *.kovcheg.bak)
python3 -m kovcheg restore ~/Kovcheg_Backups/Kovcheg_PC_2026-12-15 --dry-run
python3 -m kovcheg restore ~/Kovcheg_Backups/Kovcheg_PC_2026-12-15 --conflict backup

# Поиск проектов на диске, сверка программ и поиск по нескольким архивам
python3 -m kovcheg scan-projects
python3 -m kovcheg diff ~/Kovcheg_Backups/Kovcheg_PC_2026-12-15 --missing-only
python3 -m kovcheg vault-search ~/Old_Archives cursor
```

<a id="security"></a>
### `// безопасность`

- **Нулевая сетевая поверхность:** в кодовой базе `kovcheg/` нет ни одного сетевого импорта (`socket`, `urllib`, `http`, `ssl`, `requests` и др.) — это проверяется автоматическим AST-тестом в CI.
- **Защита от Zip Slip и Path Traversal:** каждый путь в `.zip` и `manifest.json` проверяется на выход за пределы целевого каталога; распаковка зашифрованных архивов идёт через изолированную временную директорию `0o700` с гарантированной очисткой.
- **Блокировка символических ссылок:** симлинки пропускаются при сборе, упаковке, проверке и восстановлении, исключая чтение и перезапись произвольных файлов.
- **Минимальные права доступа:** шифроархивы, приватные ключи, Wi-Fi и ENV-выгрузки получают права `0o600` (каталоги `0o700`) на POSIX-системах.
- **Защита системных файлов:** системный `hosts` и каталоги вне домашней директории не перезаписываются автоматически при восстановлении.

<a id="dev"></a>
### `// разработка`

Требуется только стандартная библиотека Python 3.10+ (для GUI на Linux — `python3-tk`):

```bash
# Запуск GUI / CLI из исходников
python3 -m kovcheg
python3 desktop/kovcheg_launcher.py --self-test

# Автотесты (логика, криптография, безопасность, AST-проверка оффлайн-режима)
python3 -m unittest discover -s tests -v
```

Структура репозитория:
- `kovcheg/` — модульное ядро (`catalog`, `collector`, `crypto`, `exporters`, `radar`, `restore`, `security`, `utils`, `cli`, `ui/`)
- `desktop/kovcheg_launcher.py` — точка входа для сборки PyInstaller
- `tests/test_kovcheg.py` — модульные тесты ядра и безопасности
- `.github/assets/` — векторный логотип (`kovcheg-logo.svg`), адаптивные баннеры и карточка превью

---

Лицензия: [MIT](LICENSE)

<p align="right"><sub><code>0ch00mexe // EOF</code></sub></p>
