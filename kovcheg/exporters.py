"""Exporters for installed apps, browser bookmarks/history, OS snapshots, and offline HTML portals.

All generated HTML portals follow the `0ch00mexe` matte monochrome design system:
- Dark default (#131416 / #181A1D / #F2F2F4) and Light (#F7F7F8 / #FFFFFF / #131416) with ◐ toggle
- Zero external assets, zero CDNs, zero emojis, zero neon accents
"""

from __future__ import annotations

import html
import json
import os
import platform
import plistlib
import re
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .catalog import CATALOG_BY_ID, item_paths_for_os
from .constants import APP_VERSION, SENSITIVE_ENV_TOKENS
from .security import chmod_private, copy_sqlite_with_wal, get_hostname, secure_temp_dir
from .utils import expand_src, format_size, get_sys_key, normalize_app_name, run_quiet

_PORTAL_COMMON_CSS = """
  :root, [data-theme="dark"] {
    --bg-canvas: #131416;
    --bg-surface: #181A1D;
    --bg-elevated: #1E2024;
    --bg-subtle: #15171A;
    --border-subtle: #222428;
    --border-default: #2B2E33;
    --border-strong: #454952;
    --text-primary: #F2F2F4;
    --text-secondary: #A1A5AE;
    --text-muted: #686C74;
    --accent-bg: #F2F2F4;
    --accent-fg: #131416;
    --dot-grid: rgba(255, 255, 255, 0.05);
  }
  [data-theme="light"] {
    --bg-canvas: #F7F7F8;
    --bg-surface: #FFFFFF;
    --bg-elevated: #EFEFF1;
    --bg-subtle: #F2F3F5;
    --border-subtle: #E4E6EA;
    --border-default: #D5D8DE;
    --border-strong: #131416;
    --text-primary: #131416;
    --text-secondary: #4E525A;
    --text-muted: #767A82;
    --accent-bg: #131416;
    --accent-fg: #F7F7F8;
    --dot-grid: rgba(19, 20, 22, 0.07);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg-canvas);
    background-image: radial-gradient(var(--dot-grid) 1px, transparent 1px);
    background-size: 24px 24px;
    color: var(--text-secondary);
    font-family: Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    font-size: 14px;
    line-height: 1.55;
  }
  .mono {
    font-family: 'JetBrains Mono', 'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  .topbar {
    position: sticky;
    top: 0;
    z-index: 10;
    height: 44px;
    background: var(--bg-subtle);
    border-bottom: 1px solid var(--border-subtle);
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 20px;
    font-size: 12px;
    color: var(--text-muted);
  }
  .topbar-left { display: flex; align-items: center; gap: 10px; }
  .dots { display: inline-flex; gap: 6px; margin-right: 4px; }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--border-default); }
  .dot.active { background: var(--text-primary); }
  .topbar-right { display: flex; align-items: center; gap: 14px; letter-spacing: 0.1em; }
  .tbtn {
    background: var(--bg-surface);
    color: var(--text-primary);
    border: 1px solid var(--border-default);
    border-radius: 4px;
    padding: 4px 10px;
    font-size: 11px;
    cursor: pointer;
    transition: border-color 140ms cubic-bezier(0.2, 0, 0, 1), background 140ms cubic-bezier(0.2, 0, 0, 1);
  }
  .tbtn:hover { border-color: var(--border-strong); background: var(--bg-elevated); }
  .wrap { max-width: 1080px; margin: 28px auto; padding: 0 20px 56px; }
  .panel {
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: 8px;
    padding: 20px;
    margin-bottom: 18px;
  }
  .sec-title {
    margin: 0 0 14px;
    font-size: 12px;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: var(--text-muted);
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .sec-title::after { content: ''; flex: 1; height: 1px; background: var(--border-subtle); }
  input[type="search"] {
    width: 100%;
    max-width: 440px;
    background: var(--bg-canvas);
    color: var(--text-primary);
    border: 1px solid var(--border-default);
    border-radius: 4px;
    padding: 8px 12px;
    font-size: 13px;
    outline: none;
  }
  input[type="search"]:focus { border-color: var(--border-strong); }
  .num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
  .footer { text-align: right; color: var(--text-muted); font-size: 11px; margin-top: 28px; letter-spacing: 0.08em; }
"""

_PORTAL_THEME_JS = """
  const root = document.documentElement;
  const tbtn = document.getElementById('th');
  function applyTheme(mode) {
    root.dataset.theme = mode;
    tbtn.textContent = mode === 'dark' ? '◐ DARK' : '◐ LIGHT';
  }
  const savedTheme = localStorage.getItem('kovcheg_portal_theme');
  const preferred = savedTheme || (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
  applyTheme(preferred);
  tbtn.addEventListener('click', () => {
    const next = root.dataset.theme === 'dark' ? 'light' : 'dark';
    localStorage.setItem('kovcheg_portal_theme', next);
    applyTheme(next);
  });
"""


def collect_human_apps() -> list[dict]:
    sys_name = get_sys_key()
    apps_by_key: dict[str, dict] = {}

    def add_app(name: str, version: str = "", publisher: str = "", source: str = "") -> None:
        clean_name = (name or "").strip()
        if not clean_name:
            return
        key = normalize_app_name(clean_name) or clean_name.lower()
        existing = apps_by_key.get(key)
        if not existing or (version and not existing.get("version")):
            apps_by_key[key] = {
                "name": clean_name,
                "version": (version or "").strip(),
                "publisher": (publisher or "").strip(),
                "source": source,
            }

    if sys_name == "windows":
        try:
            import winreg  # type: ignore

            roots = [
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
                (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            ]
            skip_re = re.compile(r"^(KB\d+|Update for |Security Update|Hotfix for )", re.IGNORECASE)
            for hive, subkey in roots:
                try:
                    with winreg.OpenKey(hive, subkey) as key:
                        for i in range(winreg.QueryInfoKey(key)[0]):
                            try:
                                sname = winreg.EnumKey(key, i)
                                with winreg.OpenKey(key, sname) as item:

                                    def _val(field: str) -> str:
                                        try:
                                            v, _ = winreg.QueryValueEx(item, field)
                                            return str(v) if v is not None else ""
                                        except OSError:
                                            return ""

                                    if _val("SystemComponent") == "1" or _val("ParentKeyName"):
                                        continue
                                    dname = _val("DisplayName")
                                    if not dname or skip_re.match(dname):
                                        continue
                                    add_app(dname, _val("DisplayVersion"), _val("Publisher"), "Windows Registry")
                            except OSError:
                                continue
                except OSError:
                    continue
        except ImportError:
            pass
    elif sys_name == "darwin":
        for root in (Path("/Applications"), Path.home() / "Applications"):
            if not root.exists():
                continue
            for app_dir in list(root.glob("*.app")) + list(root.glob("Utilities/*.app")):
                app_name, app_ver = app_dir.stem, ""
                plist_path = app_dir / "Contents" / "Info.plist"
                if plist_path.exists():
                    try:
                        with plist_path.open("rb") as pf:
                            info = plistlib.load(pf)
                        app_name = str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or app_dir.stem)
                        app_ver = str(info.get("CFBundleShortVersionString") or "")
                    except Exception:
                        pass
                add_app(app_name, app_ver, "", "Applications")
        if shutil.which("brew"):
            for flag in ("--cask", "--formula"):
                res = run_quiet(["brew", "list", flag])
                for line in res.stdout.splitlines():
                    if line.strip():
                        add_app(line.strip(), "", "", f"Homebrew ({flag.lstrip('-')})")
    else:
        desktop_dirs = [
            Path("/usr/share/applications"),
            Path("/usr/local/share/applications"),
            Path("/var/lib/flatpak/exports/share/applications"),
            Path.home() / ".local/share/applications",
        ]
        for ddir in desktop_dirs:
            if not ddir.exists():
                continue
            for df in ddir.glob("*.desktop"):
                try:
                    raw = df.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                in_entry, name_val, comment_val, no_display = False, "", "", False
                for line in raw.splitlines():
                    s = line.strip()
                    if s.startswith("["):
                        in_entry = s == "[Desktop Entry]"
                        continue
                    if not in_entry or "=" not in s:
                        continue
                    k, v = s.split("=", 1)
                    if k in ("NoDisplay", "Hidden") and v.lower() == "true":
                        no_display = True
                    elif k == "Name" and not name_val:
                        name_val = v.strip()
                    elif k == "Comment" and not comment_val:
                        comment_val = v.strip()
                if name_val and not no_display:
                    add_app(name_val, "", comment_val, "Desktop App")
        if shutil.which("flatpak"):
            res = run_quiet(["flatpak", "list", "--app", "--columns=name,version"])
            for line in res.stdout.splitlines():
                parts = [p.strip() for p in line.split("\t") if p.strip()]
                if parts:
                    add_app(parts[0], parts[1] if len(parts) > 1 else "", "", "Flatpak")
        if shutil.which("snap"):
            res = run_quiet(["snap", "list"])
            for idx, line in enumerate(res.stdout.splitlines()):
                if idx == 0 or not line.strip():
                    continue
                cols = line.split()
                if cols:
                    add_app(cols[0], cols[1] if len(cols) > 1 else "", "", "Snap")

    return sorted(apps_by_key.values(), key=lambda x: x["name"].lower())


def compare_installed_apps(old_apps: list[dict]) -> tuple[list[dict], list[dict]]:
    current_apps = collect_human_apps()
    current_keys = {normalize_app_name(a["name"]) for a in current_apps if normalize_app_name(a["name"])}
    current_raw = {a["name"].lower().strip() for a in current_apps}
    missing, installed = [], []
    for app in old_apps:
        raw = (app.get("name") or "").lower().strip()
        norm = normalize_app_name(app.get("name") or "")
        if raw in current_raw or (norm and norm in current_keys):
            installed.append(app)
        else:
            missing.append(app)
    return missing, installed


def export_human_apps_report(bundle_dir: Path) -> tuple[list[str], list[dict]]:
    pkg_dir = bundle_dir / "06_System_Packages"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    apps = collect_human_apps()
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M")
    host = get_hostname()
    os_label = f"{platform.system()} {platform.release()}"

    payload = {
        "schema_version": APP_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "hostname": host,
        "source_os": os_label,
        "total_apps": len(apps),
        "apps": apps,
    }
    (pkg_dir / "installed_apps.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        f"СПИСОК УСТАНОВЛЕННЫХ ПРОГРАММ — {host} ({os_label})",
        f"Дата сбора: {created_at} | Всего программ: {len(apps)}",
        "=" * 72,
        "",
    ]
    for idx, app in enumerate(apps, start=1):
        ver = f" v{app['version']}" if app.get("version") else ""
        pub = f" — {app['publisher']}" if app.get("publisher") else ""
        lines.append(f"{idx:>3}. {app['name']}{ver}{pub}")
    (pkg_dir / "МОИ_ПРОГРАММЫ.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    rows_html = []
    for idx, app in enumerate(apps, start=1):
        nm = html.escape(app["name"])
        vr = html.escape(app.get("version") or "—")
        pb = html.escape(app.get("publisher") or app.get("source") or "—")
        rows_html.append(
            f'<label class="row" data-name="{nm.lower()}"><input type="checkbox" data-idx="{idx}">'
            f'<span class="name">{nm}</span><span class="meta mono">{vr}</span><span class="pub">{pb}</span></label>'
        )

    storage_key_js = json.dumps(f"kovcheg_apps_{host}_{len(apps)}")
    html_doc = f"""<!doctype html>
<html lang="ru" data-theme="dark"><head><meta charset="utf-8"><title>Программы — {html.escape(host)}</title>
<style>{_PORTAL_COMMON_CSS}
  h1 {{ margin: 0 0 6px; font-size: 22px; color: var(--text-primary); letter-spacing: -0.02em; }}
  .sub {{ margin: 0 0 16px; color: var(--text-muted); font-size: 12px; }}
  .bar {{ display: flex; gap: 12px; align-items: center; justify-content: space-between; flex-wrap: wrap; }}
  .stat {{ font-size: 12px; color: var(--text-primary); font-variant-numeric: tabular-nums; }}
  .list {{ background: var(--bg-surface); border: 1px solid var(--border-default); border-radius: 8px; overflow: hidden; }}
  .row {{ display: grid; grid-template-columns: 24px 1fr 130px 220px; gap: 10px; align-items: center; padding: 10px 16px; border-bottom: 1px solid var(--border-subtle); cursor: pointer; font-size: 13px; }}
  .row:last-child {{ border-bottom: 0; }}
  .row:hover {{ background: var(--bg-elevated); }}
  .row.done .name {{ text-decoration: line-through; color: var(--text-muted); }}
  .name {{ color: var(--text-primary); font-weight: 500; }}
  .meta {{ color: var(--text-muted); font-size: 11px; text-align: right; }}
  .pub {{ color: var(--text-muted); font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
</style></head><body>
<div class="topbar mono">
  <div class="topbar-left"><span class="dots"><span class="dot active"></span><span class="dot"></span><span class="dot"></span></span><span>~/kovcheg/apps</span></div>
  <div class="topbar-right"><span>OFFLINE / v{APP_VERSION}</span><button class="tbtn mono" id="th">◐ DARK</button></div>
</div>
<div class="wrap">
  <div class="panel">
    <div class="sec-title mono">// чек-лист программ</div>
    <h1>{html.escape(host)}</h1>
    <p class="sub mono">ОС: {html.escape(os_label)} · Снято: {html.escape(created_at)} · Всего: {len(apps)}</p>
    <div class="bar"><input id="q" class="mono" type="search" placeholder="Поиск программы..."><span class="stat mono" id="stat">Отмечено: 0 / {len(apps)}</span></div>
  </div>
  <div class="list">{''.join(rows_html)}</div>
  <div class="footer mono">0ch00mexe // EOF</div>
</div>
<script>
{_PORTAL_THEME_JS}
  const key = {storage_key_js};
  const saved = JSON.parse(localStorage.getItem(key) || '{{}}');
  const boxes = [...document.querySelectorAll('input[type=checkbox]')];
  function upd() {{
    let d = 0;
    boxes.forEach(b => {{
      b.closest('.row').classList.toggle('done', b.checked);
      if (b.checked) d++;
    }});
    document.getElementById('stat').textContent = 'Отмечено: ' + d + ' / ' + boxes.length;
  }}
  boxes.forEach(b => {{
    b.checked = !!saved[b.dataset.idx];
    b.addEventListener('change', () => {{
      saved[b.dataset.idx] = b.checked;
      localStorage.setItem(key, JSON.stringify(saved));
      upd();
    }});
  }});
  document.getElementById('q').addEventListener('input', e => {{
    const v = e.target.value.trim().toLowerCase();
    document.querySelectorAll('.row').forEach(r => {{ r.style.display = !v || r.dataset.name.includes(v) ? 'grid' : 'none'; }});
  }});
  upd();
</script></body></html>"""
    (pkg_dir / "МОИ_ПРОГРАММЫ.html").write_text(html_doc, encoding="utf-8")

    return [
        "06_System_Packages/МОИ_ПРОГРАММЫ.txt",
        "06_System_Packages/МОИ_ПРОГРАММЫ.html",
        "06_System_Packages/installed_apps.json",
    ], apps


def _extract_chromium_bookmarks(node: dict, folder_path: str, browser_label: str, out: list[dict]) -> None:
    ntype = node.get("type")
    if ntype == "url":
        url = str(node.get("url", ""))
        name = str(node.get("name") or url)
        if url.startswith(("http://", "https://")):
            out.append({"browser": browser_label, "folder": folder_path, "title": name, "url": url})
    elif "children" in node:
        sub = f"{folder_path} / {node.get('name', '')}".strip(" /")
        for child in node.get("children", []):
            if isinstance(child, dict):
                _extract_chromium_bookmarks(child, sub, browser_label, out)


def export_browser_treasures(bundle_dir: Path) -> list[str]:
    """Parses bookmarks & top history across Chromium and Firefox/Zen browsers using WAL-safe copies."""
    sys_key = get_sys_key()
    chromium_ids = ("chrome", "yandex", "edge", "brave", "opera", "vivaldi")
    firefox_ids = ("firefox", "zen_browser")

    bookmarks: list[dict] = []
    history_rows: list[dict] = []

    for cid in chromium_ids:
        item = CATALOG_BY_ID.get(cid)
        if not item:
            continue
        raw_paths = item_paths_for_os(item, sys_key)
        if not raw_paths:
            continue
        root = expand_src(raw_paths[0])
        if not root.exists() or root.is_symlink():
            continue
        profile_dirs = [p for p in (root, root / "Default") if p.is_dir() and not p.is_symlink()]
        profile_dirs.extend([p for p in root.glob("Profile *") if p.is_dir() and not p.is_symlink()])
        seen_profiles: set[Path] = set()
        for pdir in profile_dirs:
            try:
                rp = pdir.resolve()
            except OSError:
                continue
            if rp in seen_profiles:
                continue
            seen_profiles.add(rp)
            label = f"{item['name'].split(' (')[0]} ({pdir.name})"

            bm_file = pdir / "Bookmarks"
            if bm_file.is_file() and not bm_file.is_symlink():
                try:
                    data = json.loads(bm_file.read_text(encoding="utf-8", errors="ignore"))
                    for _, rnode in (data.get("roots") or {}).items():
                        if isinstance(rnode, dict):
                            _extract_chromium_bookmarks(rnode, "", label, bookmarks)
                except Exception:
                    pass

            hist_file = pdir / "History"
            if hist_file.is_file() and not hist_file.is_symlink():
                try:
                    with secure_temp_dir("kovcheg_hist_") as tmp_dir:
                        tmp_db = copy_sqlite_with_wal(hist_file, tmp_dir)
                        conn = sqlite3.connect(str(tmp_db))
                        try:
                            for url, title, visits in conn.execute(
                                "SELECT url, title, visit_count FROM urls "
                                "WHERE url LIKE 'http://%' OR url LIKE 'https://%' "
                                "ORDER BY visit_count DESC, last_visit_time DESC LIMIT 120"
                            ):
                                u = str(url or "")
                                if u.startswith(("http://", "https://")):
                                    history_rows.append(
                                        {"browser": label, "url": u, "title": str(title or u), "visits": int(visits or 0)}
                                    )
                        finally:
                            conn.close()
                except Exception:
                    pass

    for fid in firefox_ids:
        item = CATALOG_BY_ID.get(fid)
        if not item:
            continue
        raw_paths = item_paths_for_os(item, sys_key)
        if not raw_paths:
            continue
        root = expand_src(raw_paths[0])
        if not root.exists() or root.is_symlink():
            continue
        # Bounded depth search for places.sqlite (avoids deep traversal)
        places_files: list[Path] = []
        for pattern in ("places.sqlite", "*/places.sqlite", "*/*/places.sqlite"):
            for pf in root.glob(pattern):
                if pf.is_file() and not pf.is_symlink():
                    places_files.append(pf)
        for places in places_files[:6]:
            label = f"{item['name'].split(' (')[0]} ({places.parent.name})"
            try:
                with secure_temp_dir("kovcheg_ff_") as tmp_dir:
                    tmp_db = copy_sqlite_with_wal(places, tmp_dir)
                    conn = sqlite3.connect(str(tmp_db))
                    try:
                        for title, url in conn.execute(
                            "SELECT COALESCE(b.title, p.title, p.url), p.url "
                            "FROM moz_bookmarks b JOIN moz_places p ON b.fk = p.id "
                            "WHERE p.url LIKE 'http://%' OR p.url LIKE 'https://%' LIMIT 1500"
                        ):
                            u = str(url or "")
                            if u.startswith(("http://", "https://")):
                                bookmarks.append({"browser": label, "folder": label, "title": str(title or u), "url": u})
                        for url, title, visits in conn.execute(
                            "SELECT url, title, visit_count FROM moz_places "
                            "WHERE url LIKE 'http://%' OR url LIKE 'https://%' "
                            "ORDER BY visit_count DESC LIMIT 120"
                        ):
                            u = str(url or "")
                            if u.startswith(("http://", "https://")):
                                history_rows.append(
                                    {"browser": label, "url": u, "title": str(title or u), "visits": int(visits or 0)}
                                )
                    finally:
                        conn.close()
            except Exception:
                pass

    if not bookmarks and not history_rows:
        return []

    out_dir = bundle_dir / "02_Browsers"
    out_dir.mkdir(parents=True, exist_ok=True)
    exported: list[str] = []

    if bookmarks:
        seen_urls: set[tuple[str, str]] = set()
        unique_bm = []
        for bm in bookmarks:
            key = (bm["browser"], bm["url"])
            if key not in seen_urls:
                seen_urls.add(key)
                unique_bm.append(bm)
        by_browser: dict[str, list[dict]] = {}
        for bm in unique_bm:
            by_browser.setdefault(bm["browser"], []).append(bm)
        parts = [
            "<!DOCTYPE NETSCAPE-Bookmark-file-1>",
            '<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">',
            f"<TITLE>Все закладки (Ковчег {APP_VERSION})</TITLE>",
            "<H1>Закладки из всех браузеров</H1>",
            "<DL><p>",
        ]
        for bname, items in by_browser.items():
            parts.append(f"  <DT><H3>{html.escape(bname)}</H3>")
            parts.append("  <DL><p>")
            for bm in items:
                parts.append(f'    <DT><A HREF="{html.escape(bm["url"])}">{html.escape(bm["title"])}</A>')
            parts.append("  </DL><p>")
        parts.append("</DL><p>")
        bm_out = out_dir / "ВСЕ_ЗАКЛАДКИ.html"
        bm_out.write_text("\n".join(parts) + "\n", encoding="utf-8")
        chmod_private(bm_out, is_dir=False)
        exported.append("02_Browsers/ВСЕ_ЗАКЛАДКИ.html")

    if history_rows:
        history_rows.sort(key=lambda x: x["visits"], reverse=True)
        dedup_hist = []
        seen_h: set[str] = set()
        for row in history_rows:
            if row["url"] not in seen_h:
                seen_h.add(row["url"])
                dedup_hist.append(row)
        rows_markup = "".join(
            f'<a class="r" data-s="{html.escape((r["title"] + " " + r["url"]).lower())}" '
            f'href="{html.escape(r["url"])}" target="_blank" rel="noopener noreferrer">'
            f'<span class="t">{html.escape(r["title"])}</span>'
            f'<span class="u mono">{html.escape(r["url"])}</span>'
            f'<span class="b mono">{html.escape(r["browser"])} · {r["visits"]} визитов</span></a>'
            for r in dedup_hist[:500]
        )
        hist_html = f"""<!doctype html>
<html lang="ru" data-theme="dark"><head><meta charset="utf-8"><title>Частые сайты (Ковчег {APP_VERSION})</title>
<style>{_PORTAL_COMMON_CSS}
  h1 {{ margin: 0 0 12px; font-size: 20px; color: var(--text-primary); letter-spacing: -0.02em; }}
  .list {{ background: var(--bg-surface); border: 1px solid var(--border-default); border-radius: 8px; overflow: hidden; }}
  .r {{ display: block; padding: 12px 16px; border-bottom: 1px solid var(--border-subtle); text-decoration: none; color: inherit; }}
  .r:last-child {{ border-bottom: 0; }}
  .r:hover {{ background: var(--bg-elevated); }}
  .t {{ display: block; font-weight: 500; font-size: 13px; color: var(--text-primary); }}
  .u {{ display: block; font-size: 11px; color: var(--text-secondary); word-break: break-all; margin-top: 2px; }}
  .b {{ display: block; font-size: 11px; color: var(--text-muted); margin-top: 3px; }}
</style></head><body>
<div class="topbar mono">
  <div class="topbar-left"><span class="dots"><span class="dot active"></span><span class="dot"></span><span class="dot"></span></span><span>~/kovcheg/history</span></div>
  <div class="topbar-right"><span>OFFLINE / v{APP_VERSION}</span><button class="tbtn mono" id="th">◐ DARK</button></div>
</div>
<div class="wrap">
  <div class="panel">
    <div class="sec-title mono">// история и частые сайты</div>
    <h1>Топ посещаемых сайтов ({len(dedup_hist[:500])})</h1>
    <input id="q" class="mono" type="search" placeholder="Найти сайт, сервис или домен...">
  </div>
  <div class="list">{rows_markup}</div>
  <div class="footer mono">0ch00mexe // EOF</div>
</div>
<script>
{_PORTAL_THEME_JS}
  document.getElementById('q').addEventListener('input', e => {{
    const v = e.target.value.trim().toLowerCase();
    document.querySelectorAll('.r').forEach(r => {{ r.style.display = !v || r.dataset.s.includes(v) ? 'block' : 'none'; }});
  }});
</script></body></html>"""
        hist_out = out_dir / "ИСТОРИЯ_И_САЙТЫ.html"
        hist_out.write_text(hist_html, encoding="utf-8")
        chmod_private(hist_out, is_dir=False)
        exported.append("02_Browsers/ИСТОРИЯ_И_САЙТЫ.html")

    return exported


def _is_sensitive_env_name(name: str) -> bool:
    upper = name.upper()
    return any(tok in upper for tok in SENSITIVE_ENV_TOKENS)


def export_hidden_treasures(
    bundle_dir: Path,
    include_secrets: bool = True,
    redact_env_secrets: bool = False,
) -> list[str]:
    """Exports OS metadata, Sticky Notes, Linux /etc snapshot, and optionally ENV/Wi-Fi secrets."""
    sys_name = get_sys_key()
    exported: list[str] = []

    keys_dir = bundle_dir / "03_Keys_And_Shell"
    keys_dir.mkdir(parents=True, exist_ok=True)

    # 1. User Environment Variables
    if include_secrets:
        env_lines = [
            f"ПЕРЕМЕННЫЕ СРЕДЫ ПОЛЬЗОВАТЕЛЯ — {get_hostname()} ({platform.system()})",
            f"Дата: {datetime.now().strftime('%Y-%m-%d %H:%M')}",
            "=" * 72,
            "",
        ]
        raw_env: list[tuple[str, str]] = []
        if sys_name == "windows":
            try:
                import winreg  # type: ignore

                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment") as key:
                    count = winreg.QueryInfoKey(key)[1]
                    for i in range(count):
                        k, v, _ = winreg.EnumValue(key, i)
                        raw_env.append((str(k), str(v)))
            except Exception:
                raw_env = sorted(os.environ.items())
        else:
            raw_env = sorted(os.environ.items())

        for k, v in raw_env:
            if redact_env_secrets and _is_sensitive_env_name(k):
                env_lines.append(f"{k}=<REDACTED>")
            else:
                env_lines.append(f"{k}={v}")

        env_file = keys_dir / "ПЕРЕМЕННЫЕ_СРЕДЫ.txt"
        env_file.write_text("\n".join(env_lines) + "\n", encoding="utf-8")
        chmod_private(env_file, is_dir=False)
        exported.append("03_Keys_And_Shell/ПЕРЕМЕННЫЕ_СРЕДЫ.txt")

    # 2. Windows-specific: Wi-Fi Passwords + Sticky Notes plain text
    if sys_name == "windows":
        if include_secrets and shutil.which("netsh"):
            res = run_quiet(["netsh", "wlan", "show", "profiles"])
            profiles = re.findall(r"(?:All User Profile|Все профили пользователей)\s*:\s*(.+)$", res.stdout, flags=re.MULTILINE)
            if not profiles:
                # Fallback for other Windows locales: indented `: <ssid>` lines after header
                profiles = re.findall(r"^\s+[^:\r\n]+:\s*(.+)$", res.stdout, flags=re.MULTILINE)
            wifi_lines = ["СОХРАНЁННЫЕ СЕТИ WI-FI И ПАРОЛИ (Windows)", "=" * 60, ""]
            found_any = False
            seen_ssids: set[str] = set()
            for prof in profiles:
                pname = prof.strip()
                if not pname or pname in seen_ssids or "\n" in pname or "\r" in pname:
                    continue
                seen_ssids.add(pname)
                det = run_quiet(["netsh", "wlan", "show", "profile", f"name={pname}", "key=clear"])
                pwd_match = re.search(r"(?:Key Content|Содержимое ключа)\s*:\s*(.+)", det.stdout)
                pwd = pwd_match.group(1).strip() if pwd_match else "(открытая сеть или недоступно)"
                wifi_lines.append(f"SSID: {pname}  |  Пароль: {pwd}")
                found_any = True
            if found_any:
                wifi_file = keys_dir / "WIFI_ПАРОЛИ.txt"
                wifi_file.write_text("\n".join(wifi_lines) + "\n", encoding="utf-8")
                chmod_private(wifi_file, is_dir=False)
                exported.append("03_Keys_And_Shell/WIFI_ПАРОЛИ.txt")

        plum = expand_src(r"%LOCALAPPDATA%\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite")
        if plum.is_file() and not plum.is_symlink():
            try:
                with secure_temp_dir("kovcheg_notes_") as tmp_dir:
                    tmp_db = copy_sqlite_with_wal(plum, tmp_dir)
                    conn = sqlite3.connect(str(tmp_db))
                    try:
                        notes_out = ["ЗАПИСКИ WINDOWS (Sticky Notes)", "=" * 60, ""]
                        idx = 0
                        for (text,) in conn.execute("SELECT Text FROM Note WHERE Text IS NOT NULL ORDER BY UpdatedAt DESC"):
                            cleaned = re.sub(r"\\id=[0-9a-fA-F-]+\s*", "", str(text)).strip()
                            if cleaned:
                                idx += 1
                                notes_out.append(f"--- Записка #{idx} ---")
                                notes_out.append(cleaned)
                                notes_out.append("")
                    finally:
                        conn.close()
                if idx > 0:
                    apps_dir = bundle_dir / "05_Apps"
                    apps_dir.mkdir(parents=True, exist_ok=True)
                    notes_file = apps_dir / "ЗАПИСКИ_WINDOWS.txt"
                    notes_file.write_text("\n".join(notes_out), encoding="utf-8")
                    chmod_private(notes_file, is_dir=False)
                    exported.append("05_Apps/ЗАПИСКИ_WINDOWS.txt")
            except Exception:
                pass

    # 3. Linux-specific: Readable /etc & system config snapshot
    elif sys_name == "linux":
        pkg_dir = bundle_dir / "06_System_Packages"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        snap = [f"СНИМОК СИСТЕМЫ LINUX — {get_hostname()}", "=" * 72, ""]
        for title, path_str in [
            ("OS Release (/etc/os-release)", "/etc/os-release"),
            ("Точки монтирования (/etc/fstab)", "/etc/fstab"),
            ("Локальные хосты (/etc/hosts)", "/etc/hosts"),
            ("Системный crontab (/etc/crontab)", "/etc/crontab"),
        ]:
            p = Path(path_str)
            if p.is_file() and not p.is_symlink():
                try:
                    snap.append(f"### {title}")
                    snap.append(p.read_text(encoding="utf-8", errors="ignore").strip())
                    snap.append("")
                except OSError:
                    pass
        sysd = Path("/etc/systemd/system")
        if sysd.is_dir():
            svcs = sorted(x.name for x in sysd.glob("*.service"))
            if svcs:
                snap.append("### Пользовательские сервисы (/etc/systemd/system)")
                snap.extend(f"  - {s}" for s in svcs)
                snap.append("")
        (pkg_dir / "linux_system_snapshot.txt").write_text("\n".join(snap) + "\n", encoding="utf-8")
        exported.append("06_System_Packages/linux_system_snapshot.txt")

    return exported


def export_it_snapshots(bundle_dir: Path) -> tuple[list[str], list[dict]]:
    pkg_dir = bundle_dir / "06_System_Packages"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    snaps, apps = export_human_apps_report(bundle_dir)

    commands: list[tuple[str, list[str], Path]] = [
        ("brew", ["brew", "bundle", "dump", f"--file={pkg_dir / 'Brewfile'}", "--force"], pkg_dir / "Brewfile"),
        (
            "winget",
            ["winget", "export", "-o", str(pkg_dir / "installed_packages.json"), "--accept-source-agreements"],
            pkg_dir / "installed_packages.json",
        ),
    ]
    for bin_name, cmd, out_path in commands:
        if shutil.which(bin_name):
            run_quiet(cmd)
            if out_path.exists():
                snaps.append(str(out_path.relative_to(bundle_dir)).replace("\\", "/"))

    stdout_dumps: list[tuple[str, list[str], Path]] = [
        ("dpkg", ["dpkg", "--get-selections"], pkg_dir / "apt_packages.txt"),
        ("pacman", ["pacman", "-Qqe"], pkg_dir / "pacman_packages.txt"),
        ("flatpak", ["flatpak", "list", "--app", "--columns=application"], pkg_dir / "flatpak_apps.txt"),
        ("pip3", ["pip3", "list", "--format=freeze"], pkg_dir / "pip_packages.txt"),
        ("npm", ["npm", "list", "-g", "--depth=0"], pkg_dir / "npm_global.txt"),
        ("crontab", ["crontab", "-l"], pkg_dir / "crontab.txt"),
        ("ollama", ["ollama", "list"], bundle_dir / "08_AI_And_Agents" / "ollama_models.txt"),
        ("code", ["code", "--list-extensions"], bundle_dir / "04_IDE_And_Tools" / "vscode_extensions.txt"),
    ]
    for bin_name, cmd, out_path in stdout_dumps:
        if shutil.which(bin_name):
            res = run_quiet(cmd)
            if res.stdout and res.stdout.strip():
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(res.stdout, encoding="utf-8")
                snaps.append(str(out_path.relative_to(bundle_dir)).replace("\\", "/"))

    return snaps, apps


def export_time_capsule_portal(
    bundle_dir: Path,
    manifest: dict,
    apps: list[dict],
    projects: list[dict],
) -> str:
    host = html.escape(str(manifest.get("hostname", "local-pc")))
    src_os = html.escape(str(manifest.get("source_os", "")))
    created = datetime.now().strftime("%Y-%m-%d %H:%M")
    total_files = int(manifest.get("total_files", 0))
    total_size = format_size(int(manifest.get("total_size_bytes", 0)))

    quick_links = []
    for rel, title, desc in [
        ("02_Browsers/ВСЕ_ЗАКЛАДКИ.html", "Все закладки браузеров", "Netscape HTML — импорт в любой браузер"),
        ("02_Browsers/ИСТОРИЯ_И_САЙТЫ.html", "Частые сайты и история", "Поиск по посещённым ресурсам"),
        ("06_System_Packages/МОИ_ПРОГРАММЫ.html", "Чек-лист программ", f"Всего: {len(apps)}"),
        ("05_Apps/ЗАПИСКИ_WINDOWS.txt", "Записки Windows", "Текстовая выгрузка Sticky Notes"),
        ("03_Keys_And_Shell/WIFI_ПАРОЛИ.txt", "Пароли Wi-Fi [SENSITIVE]", "Сохранённые сети Windows"),
        ("03_Keys_And_Shell/ПЕРЕМЕННЫЕ_СРЕДЫ.txt", "Переменные среды [SENSITIVE]", "PATH и пользовательские переменные"),
        ("06_System_Packages/linux_system_snapshot.txt", "Снимок Linux", "/etc/os-release, fstab, hosts, systemd"),
    ]:
        if (bundle_dir / rel).exists():
            quick_links.append(
                f'<a class="qcard" href="{html.escape(rel)}" target="_blank" rel="noopener noreferrer">'
                f'<div class="qt mono">{html.escape(title)}</div><div class="qd">{html.escape(desc)}</div></a>'
            )

    entries_rows = []
    for e in manifest.get("entries", []):
        if e.get("status") != "collected":
            continue
        nm = html.escape(str(e.get("name", "")))
        bp = html.escape(str(e.get("bundle_path", "")))
        fc = int(e.get("files_copied", 0))
        sz = format_size(int(e.get("bytes_copied", 0)))
        entries_rows.append(
            f'<tr data-s="{nm.lower()} {bp.lower()}"><td><span class="cell-main">{nm}</span></td>'
            f'<td><a class="link mono" href="{bp}">{bp}</a></td><td class="num mono">{fc}</td><td class="num mono">{sz}</td></tr>'
        )

    proj_rows = []
    for p in projects:
        nm = html.escape(str(p.get("name", "")))
        pt = html.escape(str(p.get("path", "")))
        mk = html.escape(", ".join(p.get("markers", [])))
        flags = []
        if p.get("has_env"):
            flags.append(".env")
        if p.get("git_dirty"):
            flags.append("dirty")
        fl_str = " · ".join(flags) if flags else "clean"
        proj_rows.append(
            f'<tr data-s="{nm.lower()} {pt.lower()} {mk.lower()}">'
            f'<td><span class="cell-main">{nm}</span><div class="sub mono">{pt}</div></td>'
            f'<td class="mono muted">{mk}</td><td class="mono">{fl_str}</td>'
            f'<td class="num mono">{format_size(int(p.get("size_bytes", 0)))}</td></tr>'
        )

    proj_section = (
        f'<div class="panel"><div class="sec-title mono">// проекты и репозитории ({len(projects)})</div>'
        f'<table><thead><tr><th>Проект</th><th>Маркеры</th><th>Статус</th><th class="num">Размер</th></tr></thead>'
        f'<tbody>{"".join(proj_rows)}</tbody></table></div>'
        if proj_rows
        else ""
    )

    doc = f"""<!doctype html>
<html lang="ru" data-theme="dark"><head><meta charset="utf-8"><title>Ковчег — {host}</title>
<style>{_PORTAL_COMMON_CSS}
  h1 {{ margin: 0 0 6px; font-size: 28px; color: var(--text-primary); letter-spacing: -0.03em; line-height: 1.15; }}
  .hero-sub {{ margin: 0 0 18px; color: var(--text-muted); font-size: 12px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; }}
  .kpi {{ background: var(--bg-canvas); border: 1px solid var(--border-subtle); border-radius: 6px; padding: 14px 16px; }}
  .kpi .l {{ font-size: 11px; color: var(--text-muted); letter-spacing: 0.1em; text-transform: uppercase; }}
  .kpi .v {{ font-size: 22px; font-weight: 600; color: var(--text-primary); margin-top: 4px; font-variant-numeric: tabular-nums; }}
  .qgrid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; margin-bottom: 18px; }}
  .qcard {{ display: block; background: var(--bg-surface); border: 1px solid var(--border-default); border-radius: 8px; padding: 14px 16px; text-decoration: none; color: inherit; transition: border-color 140ms cubic-bezier(0.2,0,0,1), background 140ms cubic-bezier(0.2,0,0,1); }}
  .qcard:hover {{ border-color: var(--border-strong); background: var(--bg-elevated); }}
  .qt {{ font-size: 12px; font-weight: 600; color: var(--text-primary); }}
  .qd {{ font-size: 12px; color: var(--text-muted); margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 12px; }}
  th, td {{ text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border-subtle); }}
  th {{ font-size: 11px; letter-spacing: 0.1em; text-transform: uppercase; color: var(--text-muted); background: var(--bg-subtle); font-weight: 500; }}
  tbody tr:hover {{ background: var(--bg-elevated); }}
  .cell-main {{ color: var(--text-primary); font-weight: 500; }}
  .link {{ font-size: 12px; color: var(--text-secondary); text-decoration: none; border-bottom: 1px solid var(--border-default); }}
  .link:hover {{ color: var(--text-primary); border-color: var(--border-strong); }}
  .sub {{ font-size: 11px; color: var(--text-muted); margin-top: 2px; }}
  .muted {{ color: var(--text-muted); font-size: 12px; }}
</style></head><body>
<div class="topbar mono">
  <div class="topbar-left"><span class="dots"><span class="dot active"></span><span class="dot"></span><span class="dot"></span></span><span>~/kovcheg/archive</span></div>
  <div class="topbar-right"><span>LOCAL-FIRST / OFFLINE / v{APP_VERSION}</span><button class="tbtn mono" id="th">◐ DARK</button></div>
</div>
<div class="wrap">
  <div class="panel">
    <div class="sec-title mono">// капсула архива</div>
    <h1 class="mono">{host}_</h1>
    <p class="hero-sub mono">ОС: {src_os} · Снято: {created} · Ковчег v{APP_VERSION}</p>
    <div class="kpis">
      <div class="kpi"><div class="l mono">Файлы</div><div class="v mono">{total_files:,}</div></div>
      <div class="kpi"><div class="l mono">Объём</div><div class="v mono">{total_size}</div></div>
      <div class="kpi"><div class="l mono">Программы</div><div class="v mono">{len(apps)}</div></div>
      <div class="kpi"><div class="l mono">Проекты</div><div class="v mono">{len(projects)}</div></div>
    </div>
  </div>
  {f'<div class="qgrid">{"".join(quick_links)}</div>' if quick_links else ''}
  {proj_section}
  <div class="panel">
    <div class="sec-title mono">// содержимое архива ({len(entries_rows)})</div>
    <input id="q" class="mono" type="search" placeholder="Поиск по разделам и проектам...">
    <table><thead><tr><th class="mono">Раздел</th><th class="mono">Папка в архиве</th><th class="num mono">Файлы</th><th class="num mono">Размер</th></tr></thead>
    <tbody>{''.join(entries_rows)}</tbody></table>
  </div>
  <div class="footer mono">0ch00mexe // EOF</div>
</div>
<script>
{_PORTAL_THEME_JS}
  document.getElementById('q').addEventListener('input', e => {{
    const v = e.target.value.trim().toLowerCase();
    document.querySelectorAll('tbody tr').forEach(tr => {{ tr.style.display = !v || (tr.dataset.s || '').includes(v) ? '' : 'none'; }});
  }});
</script></body></html>"""
    (bundle_dir / "ОТКРЫТЬ_АРХИВ.html").write_text(doc, encoding="utf-8")
    return "ОТКРЫТЬ_АРХИВ.html"
