"""Thread-safe matte monochrome Tkinter GUI for Kovcheg (0ch00mexe design system)."""

from __future__ import annotations

import json
import platform
import queue
import sys
import threading
import webbrowser
from pathlib import Path
from typing import Any, Callable

try:
    import tkinter as tk
    from tkinter import filedialog, font as tkfont, messagebox, scrolledtext, ttk
except ImportError:
    tk = None  # type: ignore[assignment]
    filedialog = None  # type: ignore[assignment]
    tkfont = None  # type: ignore[assignment]
    messagebox = None  # type: ignore[assignment]
    scrolledtext = None  # type: ignore[assignment]
    ttk = None  # type: ignore[assignment]

from ..catalog import CATALOG, item_display_path, item_paths_for_os
from ..collector import CollectConfig, run_collection, run_projects_export, select_catalog_ids_for_preset
from ..constants import APP_NAME, APP_VERSION, CATEGORY_LABELS, PRESET_LABELS
from ..exporters import compare_installed_apps
from ..radar import discover_user_projects, search_vault_archives
from ..restore import RestoreConfig, run_restore, verify_bundle
from ..security import get_hostname, is_within_directory
from ..utils import expand_src, format_size, get_sys_key
from .theme import THEME_LABELS, THEMES


def _pick_font(candidates: tuple[str, ...], fallback: str) -> str:
    try:
        avail = {f.lower(): f for f in tkfont.families()}
        for name in candidates:
            if name.lower() in avail:
                return avail[name.lower()]
    except Exception:
        pass
    return fallback


def _apply_win_dark_titlebar(root: Any, dark: bool) -> None:
    if platform.system().lower() != "windows":
        return
    try:
        import ctypes

        root.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
        val = ctypes.c_int(1 if dark else 0)
        for attr in (20, 19):
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(val), ctypes.sizeof(val))
    except Exception:
        pass


class KovchegApp:
    """100% offline monochrome desktop UI with strict worker-thread isolation."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.sys_key = get_sys_key()
        self.theme_pref_file = Path.home() / ".kovcheg_theme"
        self.theme_mode = self._load_theme_pref()
        self.current_page = "collect"

        self._ui_queue: queue.Queue[tuple[Callable[..., Any], tuple[Any, ...], dict[str, Any]]] = queue.Queue()
        self._cancel_event = threading.Event()
        self._busy = False
        self._scroll_canvases: list[tuple[tk.Widget, tk.Canvas]] = []
        self._log_boxes: list[scrolledtext.ScrolledText] = []
        self._theme_widgets: list[Callable[[dict[str, str]], None]] = []

        if self.sys_key == "windows":
            self.mono_family = _pick_font(("JetBrains Mono", "IBM Plex Mono", "Cascadia Mono", "Consolas"), "Consolas")
            self.sans_family = _pick_font(("Inter", "Onest", "Segoe UI"), "Segoe UI")
        elif self.sys_key == "darwin":
            self.mono_family = _pick_font(("JetBrains Mono", "IBM Plex Mono", "SF Mono", "Menlo"), "Menlo")
            self.sans_family = _pick_font(("Inter", "Onest", "SF Pro Text", "Helvetica Neue"), "Helvetica Neue")
        else:
            self.mono_family = _pick_font(
                ("JetBrains Mono", "IBM Plex Mono", "Fira Code", "DejaVu Sans Mono", "Liberation Mono"),
                "DejaVu Sans Mono",
            )
            self.sans_family = _pick_font(("Inter", "Onest", "Noto Sans", "DejaVu Sans"), "DejaVu Sans")

        self.root.title(f"{APP_NAME} v{APP_VERSION} — оффлайн-архив и перенос ({platform.system()})")
        self.root.geometry("1160x780")
        self.root.minsize(940, 640)

        self.active_catalog = [item for item in CATALOG if item_paths_for_os(item, self.sys_key)]
        self.exists_cache: dict[str, bool] = {}
        self.exists_labels: dict[str, ttk.Label] = {}
        self.custom_entries: list[dict[str, Any]] = []
        self.extra_project_roots: list[str] = []
        self.discovered_projects: list[dict[str, Any]] = []
        self.project_vars: dict[str, tk.BooleanVar] = {}
        self.item_vars: dict[str, tk.BooleanVar] = {}
        self.item_row_widgets: dict[str, tuple[str, str, tk.Widget]] = {}

        self._init_vars()
        self._set_app_icon()
        self._setup_styles()
        self._build_ui()
        self._apply_theme()
        self.root.bind_all("<MouseWheel>", self._on_global_mousewheel, add="+")
        self.root.bind_all("<Button-4>", self._on_global_mousewheel, add="+")
        self.root.bind_all("<Button-5>", self._on_global_mousewheel, add="+")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self.root.after(40, self._pump_ui_queue)
        self.root.after(50, self._start_initial_exists_probe)

    def _p(self) -> dict[str, str]:
        return THEMES[self.theme_mode]

    def _load_theme_pref(self) -> str:
        try:
            saved = self.theme_pref_file.read_text(encoding="utf-8").strip().lower()
            if saved in THEMES:
                return saved
        except OSError:
            pass
        return "dark"

    def _save_theme_pref(self) -> None:
        try:
            self.theme_pref_file.write_text(self.theme_mode, encoding="utf-8")
        except OSError:
            pass

    def _init_vars(self) -> None:
        self.dest_dir_var = tk.StringVar(value=str(Path.home() / "Kovcheg_Backups"))
        self.bundle_name_var = tk.StringVar(value=f"Kovcheg_{get_hostname()}")
        self.max_mb_var = tk.StringVar(value="500")
        self.excludes_var = tk.StringVar(value="*.iso, *.dmg")
        self.make_zip_var = tk.BooleanVar(value=False)
        self.encrypt_var = tk.BooleanVar(value=False)
        self.keep_unencrypted_var = tk.BooleanVar(value=False)
        self.password_var = tk.StringVar(value="")
        self.password_confirm_var = tk.StringVar(value="")
        self.include_secrets_var = tk.BooleanVar(value=True)
        self.redact_env_var = tk.BooleanVar(value=False)
        self.only_found_var = tk.BooleanVar(value=False)
        self.search_var = tk.StringVar(value="")
        self.active_cat = "all"

        self.found_summary_var = tk.StringVar(value=f"Проверка {len(self.active_catalog)} путей...")
        self.proj_status_var = tk.StringVar(value="Проектов выбрано: 0")
        self.status_badge_var = tk.StringVar(value=f"LOCAL-FIRST / OFFLINE / v{APP_VERSION}")

        self.restore_source_var = tk.StringVar(value="")
        self.restore_dry_var = tk.BooleanVar(value=True)
        self.restore_pwd_var = tk.StringVar(value="")
        self.restore_conflict_var = tk.StringVar(value="backup")

        self.diff_source_var = tk.StringVar(value="")
        self.vault_dir_var = tk.StringVar(value=str(Path.home() / "Kovcheg_Backups"))
        self.vault_query_var = tk.StringVar(value="")

    # ---------- THREAD-SAFE UI DISPATCH ----------

    def _post(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        self._ui_queue.put((fn, args, kwargs))

    def _pump_ui_queue(self) -> None:
        for _ in range(120):
            try:
                fn, args, kwargs = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                fn(*args, **kwargs)
            except Exception:
                pass
        self.root.after(40, self._pump_ui_queue)

    def _log(self, box: scrolledtext.ScrolledText, msg: str) -> None:
        def append() -> None:
            box.configure(state="normal")
            box.insert("end", msg + "\n")
            box.see("end")
            box.configure(state="disabled")

        self._post(append)

    def _clear_and_write(self, box: scrolledtext.ScrolledText, text: str) -> None:
        def write() -> None:
            box.configure(state="normal")
            box.delete("1.0", "end")
            box.insert("end", text)
            box.configure(state="disabled")

        self._post(write)

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        state_run = "disabled" if busy else "normal"
        state_stop = "normal" if busy else "disabled"
        for btn in (
            self.collect_btn,
            self.scan_proj_btn,
            self.save_proj_btn,
            self.restore_btn,
            self.verify_btn,
            self.diff_btn,
            self.vault_btn,
        ):
            btn.configure(state=state_run)
        for btn in (self.collect_stop_btn, self.proj_stop_btn, self.restore_stop_btn):
            btn.configure(state=state_stop)

    def _request_stop(self) -> None:
        if self._busy:
            self._cancel_event.set()
            self._log(self.log_box, "[STOP] Запрошена остановка операции...")

    def _on_close(self) -> None:
        self._cancel_event.set()
        self.root.destroy()

    # ---------- ICON & STYLES ----------

    def _set_app_icon(self) -> None:
        try:
            p = self._p()
            bg = p["BG_CANVAS"]
            fg = p["TEXT_PRIMARY"]
            br = p["BORDER_DEFAULT"]
            icon = tk.PhotoImage(width=32, height=32)
            icon.put(bg, to=(0, 0, 32, 32))
            icon.put(br, to=(1, 1, 31, 2))
            icon.put(br, to=(1, 30, 31, 31))
            icon.put(br, to=(1, 1, 2, 31))
            icon.put(br, to=(30, 1, 31, 31))
            # Geometric Ark hull + container vault bars
            icon.put(fg, to=(7, 9, 25, 11))
            icon.put(fg, to=(7, 13, 25, 15))
            icon.put(fg, to=(5, 18, 27, 21))
            icon.put(fg, to=(8, 21, 24, 24))
            self.root.iconphoto(True, icon)
            self._icon_ref = icon
        except Exception:
            pass

    def _setup_styles(self) -> None:
        p = self._p()
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except Exception:
            pass

        mono_sz = 10 if self.sys_key == "darwin" else 9
        sans_sz = 11 if self.sys_key == "darwin" else 9
        self._mono_font = (self.mono_family, mono_sz)
        self._mono_bold = (self.mono_family, mono_sz, "bold")
        self._mono_small = (self.mono_family, max(8, mono_sz - 1))
        self._sans_font = (self.sans_family, sans_sz)

        style.configure(".", font=self._sans_font, background=p["BG_CANVAS"], foreground=p["TEXT_SECONDARY"])
        style.configure("TFrame", background=p["BG_CANVAS"])
        style.configure("Surface.TFrame", background=p["BG_SURFACE"])
        style.configure("Card.TLabel", background=p["BG_SURFACE"], foreground=p["TEXT_SECONDARY"], font=self._sans_font)
        style.configure("Primary.TLabel", background=p["BG_SURFACE"], foreground=p["TEXT_PRIMARY"], font=self._mono_bold)
        style.configure("Muted.TLabel", background=p["BG_SURFACE"], foreground=p["TEXT_MUTED"], font=self._mono_small)
        style.configure("CanvasMuted.TLabel", background=p["BG_CANVAS"], foreground=p["TEXT_MUTED"], font=self._mono_small)
        style.configure("Badge.TLabel", background=p["BG_SURFACE"], foreground=p["TEXT_PRIMARY"], font=self._mono_small)
        style.configure("Sensitive.TLabel", background=p["BG_SURFACE"], foreground=p["TEXT_SECONDARY"], font=self._mono_small)

        style.configure(
            "Card.TCheckbutton",
            background=p["BG_SURFACE"],
            foreground=p["TEXT_PRIMARY"],
            font=self._sans_font,
            indicatorbackground=p["BG_CANVAS"],
            indicatorforeground=p["ACCENT_FG"],
        )
        style.map(
            "Card.TCheckbutton",
            background=[("active", p["BG_ELEVATED"])],
            indicatorbackground=[("selected", p["ACCENT_BG"])],
        )

        style.configure(
            "TButton",
            background=p["BG_SURFACE"],
            foreground=p["TEXT_PRIMARY"],
            font=self._mono_font,
            padding=(10, 5),
            borderwidth=1,
            bordercolor=p["BORDER_DEFAULT"],
            relief="solid",
        )
        style.map(
            "TButton",
            background=[("active", p["BG_ELEVATED"]), ("disabled", p["DISABLED_BG"])],
            foreground=[("disabled", p["DISABLED_FG"])],
            bordercolor=[("active", p["BORDER_STRONG"]), ("disabled", p["DISABLED_BORDER"])],
        )

        style.configure(
            "Accent.TButton",
            background=p["ACCENT_BG"],
            foreground=p["ACCENT_FG"],
            font=self._mono_bold,
            padding=(14, 7),
            borderwidth=1,
            bordercolor=p["ACCENT_BG"],
            relief="solid",
        )
        style.map(
            "Accent.TButton",
            background=[("active", p["ACCENT_HOVER"]), ("disabled", p["DISABLED_BG"])],
            foreground=[("active", p["ACCENT_FG"]), ("disabled", p["DISABLED_FG"])],
            bordercolor=[("disabled", p["DISABLED_BORDER"])],
        )

        style.configure(
            "Danger.TButton",
            background=p["DANGER_BG"],
            foreground=p["DANGER_FG"],
            font=self._mono_font,
            padding=(10, 6),
            borderwidth=1,
            bordercolor=p["DANGER_BORDER"],
            relief="solid",
        )
        style.map(
            "Danger.TButton",
            background=[("active", p["DANGER_HOVER_BG"]), ("disabled", p["DISABLED_BG"])],
            foreground=[("active", p["DANGER_HOVER_FG"]), ("disabled", p["DISABLED_FG"])],
            bordercolor=[("active", p["DANGER_HOVER_BORDER"]), ("disabled", p["DISABLED_BORDER"])],
        )

        style.configure(
            "CatActive.TButton",
            background=p["ACCENT_BG"],
            foreground=p["ACCENT_FG"],
            font=self._mono_bold,
            padding=(8, 4),
            borderwidth=1,
            bordercolor=p["ACCENT_BG"],
            relief="solid",
        )
        style.configure(
            "Cat.TButton",
            background=p["BG_SURFACE"],
            foreground=p["TEXT_SECONDARY"],
            font=self._mono_small,
            padding=(8, 4),
            borderwidth=1,
            bordercolor=p["BORDER_SUBTLE"],
            relief="solid",
        )
        style.map("Cat.TButton", background=[("active", p["BG_ELEVATED"])], foreground=[("active", p["TEXT_PRIMARY"])])

        style.configure(
            "TEntry",
            fieldbackground=p["BG_CANVAS"],
            foreground=p["TEXT_PRIMARY"],
            insertcolor=p["TEXT_PRIMARY"],
            bordercolor=p["BORDER_DEFAULT"],
            lightcolor=p["BORDER_DEFAULT"],
            darkcolor=p["BORDER_DEFAULT"],
            font=self._mono_font,
            padding=5,
        )
        style.configure(
            "TCombobox",
            fieldbackground=p["BG_CANVAS"],
            background=p["BG_SURFACE"],
            foreground=p["TEXT_PRIMARY"],
            arrowcolor=p["TEXT_PRIMARY"],
            bordercolor=p["BORDER_DEFAULT"],
            font=self._mono_font,
            padding=4,
        )
        style.configure(
            "Flat.Horizontal.TProgressbar",
            troughcolor=p["BORDER_SUBTLE"],
            background=p["TEXT_PRIMARY"],
            bordercolor=p["BORDER_SUBTLE"],
            lightcolor=p["TEXT_PRIMARY"],
            darkcolor=p["TEXT_PRIMARY"],
            thickness=4,
            borderwidth=0,
        )
        style.configure(
            "Vertical.TScrollbar",
            background=p["BG_ELEVATED"],
            troughcolor=p["BG_SURFACE"],
            bordercolor=p["BORDER_SUBTLE"],
            arrowcolor=p["TEXT_MUTED"],
        )

    def _toggle_theme(self) -> None:
        self.theme_mode = "light" if self.theme_mode == "dark" else "dark"
        self._save_theme_pref()
        self._apply_theme()

    def _apply_theme(self) -> None:
        p = self._p()
        self._setup_styles()
        self._set_app_icon()
        self.root.configure(bg=p["BG_CANVAS"])
        _apply_win_dark_titlebar(self.root, dark=(self.theme_mode == "dark"))

        for updater in self._theme_widgets:
            updater(p)
        for _container, cv in self._scroll_canvases:
            cv.configure(bg=p["BG_SURFACE"])
        for lb in self._log_boxes:
            lb.configure(
                bg=p["BG_SUBTLE"],
                fg=p["TEXT_PRIMARY"],
                insertbackground=p["TEXT_PRIMARY"],
                selectbackground=p["BG_ELEVATED"],
                selectforeground=p["TEXT_PRIMARY"],
                highlightbackground=p["BORDER_DEFAULT"],
                highlightcolor=p["BORDER_STRONG"],
            )
        self.theme_btn.configure(text=THEME_LABELS[self.theme_mode])
        self._switch_page(self.current_page)

    def _make_panel(self, parent: tk.Widget, section_title: str, expand: bool = False) -> ttk.Frame:
        outer = tk.Frame(parent, highlightthickness=1, bd=0)
        outer.pack(fill="both" if expand else "x", expand=expand, pady=(0, 10))

        hdr = tk.Frame(outer, bd=0)
        hdr.pack(fill="x", padx=12, pady=(10, 6))
        lbl = tk.Label(hdr, text=section_title, font=self._mono_small, anchor="w")
        lbl.pack(side="left")
        line = tk.Frame(hdr, height=1)
        line.pack(side="left", fill="x", expand=True, padx=(10, 0))

        body = ttk.Frame(outer, style="Surface.TFrame", padding=(12, 0, 12, 10))
        body.pack(fill="both" if expand else "x", expand=expand)

        def _retheme(p: dict[str, str]) -> None:
            outer.configure(bg=p["BG_SURFACE"], highlightbackground=p["BORDER_DEFAULT"])
            hdr.configure(bg=p["BG_SURFACE"])
            lbl.configure(bg=p["BG_SURFACE"], fg=p["TEXT_MUTED"])
            line.configure(bg=p["BORDER_SUBTLE"])

        self._theme_widgets.append(_retheme)
        return body

    # ---------- BUILD UI ----------

    def _build_ui(self) -> None:
        # 1. TOP TERMINAL STATUS BAR (42px)
        topbar = tk.Frame(self.root, height=42, bd=0)
        topbar.pack(side="top", fill="x")
        topbar.pack_propagate(False)
        top_border = tk.Frame(self.root, height=1, bd=0)
        top_border.pack(side="top", fill="x")

        dots_frame = tk.Frame(topbar, bd=0)
        dots_frame.pack(side="left", padx=(16, 8))
        d1 = tk.Canvas(dots_frame, width=8, height=8, highlightthickness=0, bd=0)
        d2 = tk.Canvas(dots_frame, width=8, height=8, highlightthickness=0, bd=0)
        d3 = tk.Canvas(dots_frame, width=8, height=8, highlightthickness=0, bd=0)
        for idx, dc in enumerate((d1, d2, d3)):
            dc.pack(side="left", padx=(0, 5))
            dc.create_oval(1, 1, 7, 7, outline="", tags=f"dot{idx}")

        lbl_path = tk.Label(topbar, text="~/kovcheg", font=self._mono_bold)
        lbl_path.pack(side="left", padx=(4, 0))

        self.theme_btn = tk.Button(
            topbar,
            text=THEME_LABELS[self.theme_mode],
            font=self._mono_small,
            bd=0,
            highlightthickness=1,
            padx=10,
            pady=3,
            cursor="hand2",
            command=self._toggle_theme,
        )
        self.theme_btn.pack(side="right", padx=(10, 14))

        lbl_status = tk.Label(topbar, textvariable=self.status_badge_var, font=self._mono_small)
        lbl_status.pack(side="right")

        def _retheme_topbar(p: dict[str, str]) -> None:
            topbar.configure(bg=p["BG_SUBTLE"])
            top_border.configure(bg=p["BORDER_SUBTLE"])
            dots_frame.configure(bg=p["BG_SUBTLE"])
            for dc, col in ((d1, p["DOT_1"]), (d2, p["DOT_2"]), (d3, p["DOT_3"])):
                dc.configure(bg=p["BG_SUBTLE"])
                dc.itemconfigure("all", fill=col)
            lbl_path.configure(bg=p["BG_SUBTLE"], fg=p["TEXT_PRIMARY"])
            lbl_status.configure(bg=p["BG_SUBTLE"], fg=p["TEXT_MUTED"])
            self.theme_btn.configure(
                bg=p["BG_SURFACE"],
                fg=p["TEXT_PRIMARY"],
                activebackground=p["BG_ELEVATED"],
                activeforeground=p["TEXT_PRIMARY"],
                highlightbackground=p["BORDER_DEFAULT"],
            )

        self._theme_widgets.append(_retheme_topbar)

        # 2. WORKSPACE SHELL (LEFT RAIL + CONTENT)
        shell = tk.Frame(self.root, bd=0)
        shell.pack(fill="both", expand=True)

        rail = tk.Frame(shell, width=228, bd=0)
        rail.pack(side="left", fill="y")
        rail.pack_propagate(False)
        rail_edge = tk.Frame(shell, width=1, bd=0)
        rail_edge.pack(side="left", fill="y")

        brand = tk.Frame(rail, bd=0)
        brand.pack(fill="x", padx=16, pady=(18, 12))
        lbl_brand = tk.Label(brand, text=f"КОВЧЕГ_", font=(self.mono_family, 15, "bold"))
        lbl_brand.pack(anchor="w")
        lbl_os = tk.Label(brand, text=f"v{APP_VERSION} · {platform.system().upper()}", font=self._mono_small)
        lbl_os.pack(anchor="w", pady=(2, 0))
        rail_sep = tk.Frame(rail, height=1, bd=0)
        rail_sep.pack(fill="x", padx=14, pady=(0, 12))

        self.nav_buttons: dict[str, tk.Button] = {}
        self.pages: dict[str, tk.Frame] = {}
        nav_items = [
            ("collect", "01 // Сбор и архив"),
            ("projects", "02 // Радар проектов"),
            ("restore", "03 // Восстановление"),
            ("vault", "04 // Сверка и поиск"),
        ]
        for pid, label in nav_items:
            btn = tk.Button(
                rail,
                text=label,
                anchor="w",
                padx=12,
                pady=9,
                bd=0,
                highlightthickness=1,
                cursor="hand2",
                font=self._mono_font,
                command=lambda p_id=pid: self._switch_page(p_id),
            )
            btn.pack(fill="x", padx=14, pady=3)
            self.nav_buttons[pid] = btn

        info_card = tk.Frame(rail, highlightthickness=1, bd=0, padx=12, pady=12)
        info_card.pack(side="bottom", fill="x", padx=14, pady=14)
        lbl_st_hdr = tk.Label(info_card, text="// статус", font=self._mono_small)
        lbl_st_hdr.pack(anchor="w")
        lbl_st_found = tk.Label(info_card, textvariable=self.found_summary_var, font=self._mono_small)
        lbl_st_found.pack(anchor="w", pady=(6, 2))
        lbl_st_proj = tk.Label(info_card, textvariable=self.proj_status_var, font=self._mono_small)
        lbl_st_proj.pack(anchor="w", pady=(0, 6))
        lbl_st_note = tk.Label(
            info_card,
            text="Только копирование.\nСимлинки блокируются.\nСеть отключена.",
            justify="left",
            font=self._mono_small,
        )
        lbl_st_note.pack(anchor="w")

        content = tk.Frame(shell, bd=0)
        content.pack(side="left", fill="both", expand=True, padx=16, pady=14)

        for pid, _ in nav_items:
            self.pages[pid] = tk.Frame(content, bd=0)

        def _retheme_shell(p: dict[str, str]) -> None:
            shell.configure(bg=p["BG_CANVAS"])
            rail.configure(bg=p["BG_SUBTLE"])
            rail_edge.configure(bg=p["BORDER_SUBTLE"])
            brand.configure(bg=p["BG_SUBTLE"])
            lbl_brand.configure(bg=p["BG_SUBTLE"], fg=p["TEXT_PRIMARY"])
            lbl_os.configure(bg=p["BG_SUBTLE"], fg=p["TEXT_MUTED"])
            rail_sep.configure(bg=p["BORDER_SUBTLE"])
            info_card.configure(bg=p["BG_SURFACE"], highlightbackground=p["BORDER_DEFAULT"])
            lbl_st_hdr.configure(bg=p["BG_SURFACE"], fg=p["TEXT_MUTED"])
            lbl_st_found.configure(bg=p["BG_SURFACE"], fg=p["TEXT_PRIMARY"])
            lbl_st_proj.configure(bg=p["BG_SURFACE"], fg=p["TEXT_SECONDARY"])
            lbl_st_note.configure(bg=p["BG_SURFACE"], fg=p["TEXT_MUTED"])
            content.configure(bg=p["BG_CANVAS"])
            for fr in self.pages.values():
                fr.configure(bg=p["BG_CANVAS"])

        self._theme_widgets.append(_retheme_shell)

        self._build_collect_page(self.pages["collect"])
        self._build_projects_page(self.pages["projects"])
        self._build_restore_page(self.pages["restore"])
        self._build_vault_page(self.pages["vault"])
        self._switch_page("collect")

    def _build_collect_page(self, page: tk.Frame) -> None:
        cfg = self._make_panel(page, "// параметры архива")

        r1 = ttk.Frame(cfg, style="Surface.TFrame")
        r1.pack(fill="x", pady=2)
        ttk.Label(r1, text="Куда сохранить:", width=16, style="Card.TLabel").pack(side="left")
        ttk.Entry(r1, textvariable=self.dest_dir_var).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(r1, text="Выбрать...", command=self._choose_dest_dir).pack(side="left")

        r2 = ttk.Frame(cfg, style="Surface.TFrame")
        r2.pack(fill="x", pady=4)
        ttk.Label(r2, text="Имя архива:", width=16, style="Card.TLabel").pack(side="left")
        ttk.Entry(r2, textvariable=self.bundle_name_var, width=22).pack(side="left", padx=(6, 12))
        ttk.Label(r2, text="Лимит файла (МБ):", style="Card.TLabel").pack(side="left")
        ttk.Entry(r2, textvariable=self.max_mb_var, width=6).pack(side="left", padx=(6, 12))
        ttk.Label(r2, text="Исключить:", style="Card.TLabel").pack(side="left")
        ttk.Entry(r2, textvariable=self.excludes_var, width=18).pack(side="left", padx=6)
        ttk.Button(r2, text="+ Своя папка", command=self._add_custom_folder).pack(side="right")

        r3 = ttk.Frame(cfg, style="Surface.TFrame")
        r3.pack(fill="x", pady=3)
        for text, var in (
            ("Упаковать в .zip", self.make_zip_var),
            ("Шифровать (.kovcheg)", self.encrypt_var),
        ):
            cb = ttk.Checkbutton(r3, text=text, variable=var, style="Card.TCheckbutton")
            cb.state(["!alternate"])
            cb.pack(side="left", padx=(0, 10))
        ttk.Label(r3, text="Пароль:", style="Muted.TLabel").pack(side="left", padx=(2, 4))
        ttk.Entry(r3, textvariable=self.password_var, show="*", width=15).pack(side="left", padx=(0, 8))
        ttk.Label(r3, text="Повтор:", style="Muted.TLabel").pack(side="left", padx=(0, 4))
        ttk.Entry(r3, textvariable=self.password_confirm_var, show="*", width=15).pack(side="left")

        r4 = ttk.Frame(cfg, style="Surface.TFrame")
        r4.pack(fill="x", pady=(2, 0))
        cb_sec = ttk.Checkbutton(
            r4,
            text="Выгружать Wi-Fi и ENV в текст [SENSITIVE]",
            variable=self.include_secrets_var,
            style="Card.TCheckbutton",
        )
        cb_sec.state(["!alternate"])
        cb_sec.pack(side="left", padx=(0, 14))
        cb_red = ttk.Checkbutton(
            r4,
            text="Маскировать токены в ENV (<REDACTED>)",
            variable=self.redact_env_var,
            style="Card.TCheckbutton",
        )
        cb_red.state(["!alternate"])
        cb_red.pack(side="left", padx=(0, 14))
        cb_keep = ttk.Checkbutton(
            r4,
            text="Оставлять открытую папку при шифровании",
            variable=self.keep_unencrypted_var,
            style="Card.TCheckbutton",
        )
        cb_keep.state(["!alternate"])
        cb_keep.pack(side="left")

        cat_body = self._make_panel(page, "// каталог модулей", expand=True)

        preset_bar = ttk.Frame(cat_body, style="Surface.TFrame")
        preset_bar.pack(fill="x", pady=(0, 6))
        ttk.Label(preset_bar, text="Сценарий:", style="Muted.TLabel").pack(side="left", padx=(0, 8))
        for pid, plabel in PRESET_LABELS.items():
            ttk.Button(preset_bar, text=plabel, command=lambda m=pid: self._apply_preset(m)).pack(side="left", padx=(0, 5))
        ttk.Button(preset_bar, text="Снять все", command=lambda: self._apply_preset("none")).pack(side="right")

        filter_bar = ttk.Frame(cat_body, style="Surface.TFrame")
        filter_bar.pack(fill="x", pady=(0, 6))
        self.cat_buttons: dict[str, ttk.Button] = {}
        for cid, clabel in CATEGORY_LABELS.items():
            b = ttk.Button(
                filter_bar,
                text=clabel,
                style="CatActive.TButton" if cid == "all" else "Cat.TButton",
                command=lambda c=cid: self._set_category_filter(c),
            )
            b.pack(side="left", padx=(0, 4))
            self.cat_buttons[cid] = b

        search_row = ttk.Frame(cat_body, style="Surface.TFrame")
        search_row.pack(fill="x", pady=(0, 6))
        ttk.Label(search_row, text="Поиск:", style="Muted.TLabel").pack(side="left", padx=(0, 6))
        ttk.Entry(search_row, textvariable=self.search_var, width=30).pack(side="left")
        self.search_var.trace_add("write", lambda *_: self._refresh_catalog_filter())
        cb_found = ttk.Checkbutton(
            search_row,
            text="Только найденные на этом ПК",
            variable=self.only_found_var,
            style="Card.TCheckbutton",
            command=self._refresh_catalog_filter,
        )
        cb_found.state(["!alternate"])
        cb_found.pack(side="left", padx=14)

        list_wrap = ttk.Frame(cat_body, style="Surface.TFrame")
        list_wrap.pack(fill="both", expand=True)
        canvas = tk.Canvas(list_wrap, highlightthickness=0, bd=0)
        scrollbar = ttk.Scrollbar(list_wrap, orient="vertical", command=canvas.yview)
        self.list_inner = ttk.Frame(canvas, style="Surface.TFrame")
        self.list_inner.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        list_win_id = canvas.create_window((0, 0), window=self.list_inner, anchor="nw")
        canvas.bind("<Configure>", lambda e, c=canvas, w=list_win_id: c.itemconfigure(w, width=e.width))
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self._scroll_canvases.append((list_wrap, canvas))

        for item in self.active_catalog:
            var = tk.BooleanVar(value=bool(item.get("default", False)))
            self.item_vars[item["id"]] = var
            src_disp = item_display_path(item, self.sys_key)
            row = ttk.Frame(self.list_inner, style="Surface.TFrame")
            row.pack(fill="x", pady=2, padx=2)
            cb = ttk.Checkbutton(row, text=item["name"], variable=var, style="Card.TCheckbutton")
            cb.state(["!alternate"])
            cb.pack(side="left", anchor="w")
            found_lbl = ttk.Label(row, text="", style="Badge.TLabel")
            found_lbl.pack(side="left", anchor="w")
            self.exists_labels[item["id"]] = found_lbl
            if item.get("sensitive"):
                ttk.Label(row, text="  [SENSITIVE]", style="Sensitive.TLabel").pack(side="left", anchor="w")
            ttk.Label(row, text=f"  {src_disp}", style="Muted.TLabel").pack(side="left", anchor="w")
            self.item_row_widgets[item["id"]] = (item.get("category", "apps"), f"{item['name']} {src_disp}".lower(), row)

        actions = ttk.Frame(page)
        actions.pack(fill="x", pady=(0, 8))
        self.collect_btn = ttk.Button(actions, text="Собрать архив", style="Accent.TButton", command=self._start_collect)
        self.collect_btn.pack(side="left", padx=(0, 8))
        self.collect_stop_btn = ttk.Button(
            actions,
            text="Стоп",
            style="Danger.TButton",
            state="disabled",
            command=self._request_stop,
        )
        self.collect_stop_btn.pack(side="left", padx=(0, 12))
        self.progress = ttk.Progressbar(actions, mode="determinate", style="Flat.Horizontal.TProgressbar")
        self.progress.pack(side="left", fill="x", expand=True)

        self.log_box = scrolledtext.ScrolledText(
            page,
            height=7,
            state="disabled",
            font=self._mono_small,
            relief="flat",
            highlightthickness=1,
            bd=0,
            padx=10,
            pady=8,
        )
        self.log_box.pack(fill="x")
        self._log_boxes.append(self.log_box)

    def _build_projects_page(self, page: tk.Frame) -> None:
        top = self._make_panel(page, "// радар локальных проектов")
        bar = ttk.Frame(top, style="Surface.TFrame")
        bar.pack(fill="x")
        self.scan_proj_btn = ttk.Button(bar, text="Найти проекты", style="Accent.TButton", command=self._start_project_scan)
        self.scan_proj_btn.pack(side="left", padx=(0, 8))
        self.proj_stop_btn = ttk.Button(bar, text="Стоп", style="Danger.TButton", state="disabled", command=self._request_stop)
        self.proj_stop_btn.pack(side="left", padx=(0, 8))
        ttk.Button(bar, text="+ Папка для поиска...", command=self._add_project_scan_root).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="Выбрать все", command=lambda: self._toggle_all_projects(True)).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="Снять все", command=lambda: self._toggle_all_projects(False)).pack(side="left")
        ttk.Label(
            top,
            text="Проверка истории Cursor / VS Code и локальных папок. Каталоги node_modules, .venv и target пропускаются.",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(8, 0))

        plist = self._make_panel(page, "// найденные репозитории", expand=True)
        wrap = ttk.Frame(plist, style="Surface.TFrame")
        wrap.pack(fill="both", expand=True)
        p_canvas = tk.Canvas(wrap, highlightthickness=0, bd=0)
        p_scroll = ttk.Scrollbar(wrap, orient="vertical", command=p_canvas.yview)
        self.proj_inner = ttk.Frame(p_canvas, style="Surface.TFrame")
        self.proj_inner.bind("<Configure>", lambda _e: p_canvas.configure(scrollregion=p_canvas.bbox("all")))
        proj_win_id = p_canvas.create_window((0, 0), window=self.proj_inner, anchor="nw")
        p_canvas.bind("<Configure>", lambda e, c=p_canvas, w=proj_win_id: c.itemconfigure(w, width=e.width))
        p_canvas.configure(yscrollcommand=p_scroll.set)
        p_canvas.pack(side="left", fill="both", expand=True)
        p_scroll.pack(side="right", fill="y")
        self._scroll_canvases.append((wrap, p_canvas))
        ttk.Label(
            self.proj_inner,
            text="Нажмите «Найти проекты», чтобы просканировать рабочие каталоги.",
            style="Muted.TLabel",
        ).pack(anchor="w", padx=4, pady=6)

        act = ttk.Frame(page)
        act.pack(fill="x", pady=(0, 8))
        self.save_proj_btn = ttk.Button(
            act,
            text="Сохранить выбранные сейчас",
            style="Accent.TButton",
            command=self._start_save_selected_projects,
        )
        self.save_proj_btn.pack(side="left", padx=(0, 8))
        ttk.Button(act, text="Включить в общий сбор ->", command=self._confirm_projects_to_collect).pack(side="left", padx=(0, 12))
        self.proj_progress = ttk.Progressbar(act, mode="determinate", style="Flat.Horizontal.TProgressbar")
        self.proj_progress.pack(side="left", fill="x", expand=True)

        self.proj_log = scrolledtext.ScrolledText(
            page,
            height=6,
            state="disabled",
            font=self._mono_small,
            relief="flat",
            highlightthickness=1,
            bd=0,
            padx=10,
            pady=8,
        )
        self.proj_log.pack(fill="x")
        self._log_boxes.append(self.proj_log)

    def _build_restore_page(self, page: tk.Frame) -> None:
        cfg = self._make_panel(page, "// восстановление и проверка целостности")
        r1 = ttk.Frame(cfg, style="Surface.TFrame")
        r1.pack(fill="x", pady=3)
        ttk.Entry(r1, textvariable=self.restore_source_var).pack(side="left", fill="x", expand=True, padx=(0, 6))
        ttk.Button(r1, text="Папка архива...", command=self._choose_restore_dir).pack(side="left", padx=(0, 4))
        ttk.Button(r1, text="Файл .kovcheg...", command=self._choose_restore_file).pack(side="left")

        r2 = ttk.Frame(cfg, style="Surface.TFrame")
        r2.pack(fill="x", pady=4)
        cb_dry = ttk.Checkbutton(
            r2,
            text="Предпросмотр без записи (--dry-run)",
            variable=self.restore_dry_var,
            style="Card.TCheckbutton",
        )
        cb_dry.state(["!alternate"])
        cb_dry.pack(side="left", padx=(0, 14))
        ttk.Label(r2, text="Конфликты:", style="Muted.TLabel").pack(side="left", padx=(0, 4))
        ttk.Combobox(
            r2,
            textvariable=self.restore_conflict_var,
            values=("backup", "skip", "overwrite"),
            state="readonly",
            width=10,
        ).pack(side="left", padx=(0, 14))
        ttk.Label(r2, text="Пароль (.kovcheg):", style="Muted.TLabel").pack(side="left", padx=(0, 4))
        ttk.Entry(r2, textvariable=self.restore_pwd_var, show="*", width=20).pack(side="left")

        act = ttk.Frame(page)
        act.pack(fill="x", pady=(0, 8))
        self.restore_btn = ttk.Button(act, text="Запустить восстановление", style="Accent.TButton", command=self._start_restore)
        self.restore_btn.pack(side="left", padx=(0, 8))
        self.verify_btn = ttk.Button(act, text="Проверить целостность (Verify)", command=self._start_verify)
        self.verify_btn.pack(side="left", padx=(0, 8))
        self.restore_stop_btn = ttk.Button(act, text="Стоп", style="Danger.TButton", state="disabled", command=self._request_stop)
        self.restore_stop_btn.pack(side="left", padx=(0, 12))
        self.restore_progress = ttk.Progressbar(act, mode="determinate", style="Flat.Horizontal.TProgressbar")
        self.restore_progress.pack(side="left", fill="x", expand=True)

        self.restore_log = scrolledtext.ScrolledText(
            page,
            height=22,
            state="disabled",
            font=self._mono_small,
            relief="flat",
            highlightthickness=1,
            bd=0,
            padx=10,
            pady=8,
        )
        self.restore_log.pack(fill="both", expand=True)
        self._log_boxes.append(self.restore_log)

    def _build_vault_page(self, page: tk.Frame) -> None:
        diff_panel = self._make_panel(page, "// сверка программ и портал архива")
        d1 = ttk.Frame(diff_panel, style="Surface.TFrame")
        d1.pack(fill="x", pady=3)
        ttk.Entry(d1, textvariable=self.diff_source_var).pack(side="left", fill="x", expand=True, padx=(0, 6))
        ttk.Button(d1, text="Папка архива...", command=self._choose_diff_dir).pack(side="left", padx=(0, 4))
        ttk.Button(d1, text="installed_apps.json...", command=self._choose_diff_json).pack(side="left")

        d2 = ttk.Frame(diff_panel, style="Surface.TFrame")
        d2.pack(fill="x", pady=(6, 0))
        self.diff_btn = ttk.Button(d2, text="Сверить программы", style="Accent.TButton", command=self._start_diff_apps)
        self.diff_btn.pack(side="left", padx=(0, 8))
        ttk.Button(d2, text="Открыть ОТКРЫТЬ_АРХИВ.html", command=self._open_portal_html).pack(side="left", padx=(0, 8))
        ttk.Button(d2, text="Открыть МОИ_ПРОГРАММЫ.html", command=self._open_html_checklist).pack(side="left")

        vault_panel = self._make_panel(page, "// поиск по нескольким архивам (multi-pc vault)")
        v1 = ttk.Frame(vault_panel, style="Surface.TFrame")
        v1.pack(fill="x", pady=2)
        ttk.Label(v1, text="Папка хранилища:", width=17, style="Card.TLabel").pack(side="left")
        ttk.Entry(v1, textvariable=self.vault_dir_var).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(v1, text="Выбрать...", command=self._choose_vault_dir).pack(side="left")

        v2 = ttk.Frame(vault_panel, style="Surface.TFrame")
        v2.pack(fill="x", pady=(6, 0))
        ttk.Label(v2, text="Запрос:", width=17, style="Card.TLabel").pack(side="left")
        ttk.Entry(v2, textvariable=self.vault_query_var).pack(side="left", fill="x", expand=True, padx=6)
        self.vault_btn = ttk.Button(v2, text="Искать по архивам", command=self._start_vault_search)
        self.vault_btn.pack(side="left")

        self.diff_log = scrolledtext.ScrolledText(
            page,
            height=16,
            state="disabled",
            font=self._mono_small,
            relief="flat",
            highlightthickness=1,
            bd=0,
            padx=10,
            pady=8,
        )
        self.diff_log.pack(fill="both", expand=True)
        self._log_boxes.append(self.diff_log)

    # ---------- NAVIGATION, FILTERING & WHEEL ----------

    def _switch_page(self, page_id: str) -> None:
        self.current_page = page_id
        p = self._p()
        for pid, frame in self.pages.items():
            if pid == page_id:
                frame.pack(fill="both", expand=True)
            else:
                frame.pack_forget()
        for pid, btn in self.nav_buttons.items():
            if pid == page_id:
                btn.configure(
                    bg=p["ACCENT_BG"],
                    fg=p["ACCENT_FG"],
                    activebackground=p["ACCENT_HOVER"],
                    activeforeground=p["ACCENT_FG"],
                    highlightbackground=p["ACCENT_BG"],
                )
            else:
                btn.configure(
                    bg=p["BG_SUBTLE"],
                    fg=p["TEXT_SECONDARY"],
                    activebackground=p["BG_ELEVATED"],
                    activeforeground=p["TEXT_PRIMARY"],
                    highlightbackground=p["BORDER_SUBTLE"],
                )

    def _on_global_mousewheel(self, event: tk.Event) -> None:
        widget = self.root.winfo_containing(event.x_root, event.y_root)
        if widget is None:
            return
        for container, canvas in self._scroll_canvases:
            if not container.winfo_ismapped():
                continue
            cur: Any = widget
            while cur is not None:
                if cur is container:
                    if getattr(event, "delta", 0):
                        step = int(-1 * (event.delta / 120)) if abs(event.delta) >= 120 else (-1 if event.delta > 0 else 1)
                        canvas.yview_scroll(step, "units")
                    elif getattr(event, "num", None) == 4:
                        canvas.yview_scroll(-2, "units")
                    elif getattr(event, "num", None) == 5:
                        canvas.yview_scroll(2, "units")
                    return
                cur = getattr(cur, "master", None)

    def _set_category_filter(self, cat_id: str) -> None:
        self.active_cat = cat_id
        for cid, btn in self.cat_buttons.items():
            btn.configure(style="CatActive.TButton" if cid == cat_id else "Cat.TButton")
        self._refresh_catalog_filter()

    def _refresh_catalog_filter(self) -> None:
        q = self.search_var.get().strip().lower()
        only_found = self.only_found_var.get()
        for item_id, (cat, search_blob, widget) in self.item_row_widgets.items():
            cat_ok = self.active_cat == "all" or cat == self.active_cat
            q_ok = not q or q in search_blob
            found_ok = not only_found or self.exists_cache.get(item_id, False)
            if cat_ok and q_ok and found_ok:
                widget.pack(fill="x", pady=2, padx=2)
            else:
                widget.pack_forget()

    def _apply_preset(self, mode: str) -> None:
        if mode == "none":
            chosen: set[str] = set()
        else:
            chosen = set(select_catalog_ids_for_preset(mode, sys_key=self.sys_key))
        for item_id, var in self.item_vars.items():
            if mode == "none":
                var.set(False)
            elif mode == "old_life":
                var.set(True)
            else:
                var.set(item_id in chosen or item_id.startswith("custom_"))

    def _start_initial_exists_probe(self) -> None:
        def worker() -> None:
            result: dict[str, bool] = {}
            for item in self.active_catalog:
                paths = item_paths_for_os(item, self.sys_key)
                result[item["id"]] = any(expand_src(p).exists() for p in paths)

            def apply_probe() -> None:
                self.exists_cache.update(result)
                found_count = sum(1 for v in result.values() if v)
                self.found_summary_var.set(f"Найдено: {found_count} / {len(self.active_catalog)}")
                for iid, exists in result.items():
                    lbl = self.exists_labels.get(iid)
                    if lbl is not None:
                        lbl.configure(text="  [НАЙДЕН]" if exists else "")
                self._refresh_catalog_filter()

            self._post(apply_probe)

        threading.Thread(target=worker, daemon=True).start()

    # ---------- DIALOGS ----------

    def _choose_dest_dir(self) -> None:
        picked = filedialog.askdirectory(initialdir=self.dest_dir_var.get())
        if picked:
            self.dest_dir_var.set(picked)

    def _add_custom_folder(self) -> None:
        picked = filedialog.askdirectory(title="Выберите дополнительную папку")
        if not picked:
            return
        folder_name = Path(picked).name or "CustomFolder"
        cid = f"custom_{len(self.custom_entries) + 1}"
        entry = {"id": cid, "name": f"Своя папка: {folder_name}", "source_path": picked}
        self.custom_entries.append(entry)
        self.exists_cache[cid] = True
        var = tk.BooleanVar(value=True)
        self.item_vars[cid] = var
        row = ttk.Frame(self.list_inner, style="Surface.TFrame")
        row.pack(fill="x", pady=2, padx=2)
        cb = ttk.Checkbutton(row, text=entry["name"], variable=var, style="Card.TCheckbutton")
        cb.state(["!alternate"])
        cb.pack(side="left", anchor="w")
        ttk.Label(row, text="  [НАЙДЕН]", style="Badge.TLabel").pack(side="left", anchor="w")
        ttk.Label(row, text=f"  {picked}", style="Muted.TLabel").pack(side="left", anchor="w")
        self.item_row_widgets[cid] = ("personal", f"{entry['name']} {picked}".lower(), row)

    def _choose_restore_dir(self) -> None:
        picked = filedialog.askdirectory()
        if picked:
            self.restore_source_var.set(picked)

    def _choose_restore_file(self) -> None:
        picked = filedialog.askopenfilename(filetypes=[("Kovcheg Encrypted", "*.kovcheg"), ("All", "*.*")])
        if picked:
            self.restore_source_var.set(picked)

    def _choose_diff_dir(self) -> None:
        picked = filedialog.askdirectory(title="Выберите папку архива Ковчег")
        if picked:
            self.diff_source_var.set(picked)

    def _choose_diff_json(self) -> None:
        picked = filedialog.askopenfilename(filetypes=[("Installed Apps JSON", "*.json"), ("All", "*.*")])
        if picked:
            self.diff_source_var.set(picked)

    def _choose_vault_dir(self) -> None:
        picked = filedialog.askdirectory(title="Выберите папку хранилища с архивами")
        if picked:
            self.vault_dir_var.set(picked)

    # ---------- WORKERS (ALL SNAPSHOTTED IN MAIN THREAD) ----------

    def _start_collect(self) -> None:
        if self._busy:
            return
        encrypt = self.encrypt_var.get()
        pwd = self.password_var.get()
        pwd2 = self.password_confirm_var.get()
        if encrypt:
            if not pwd:
                messagebox.showwarning("Пароль", "Укажите пароль для шифрования архива .kovcheg.")
                return
            if pwd != pwd2:
                messagebox.showwarning("Пароль", "Пароль и подтверждение не совпадают.")
                return

        try:
            max_mb = max(0, int(self.max_mb_var.get().strip() or "0"))
        except ValueError:
            messagebox.showwarning("Лимит файла", "Лимит файла должен быть целым числом в МБ.")
            return

        selected_ids = tuple(item["id"] for item in self.active_catalog if self.item_vars[item["id"]].get())
        selected_custom = tuple(c for c in self.custom_entries if self.item_vars.get(c["id"]) and self.item_vars[c["id"]].get())
        selected_projects = tuple(
            p for p in self.discovered_projects if self.project_vars.get(p["path"]) and self.project_vars[p["path"]].get()
        )
        extra_excludes = tuple(s.strip() for s in self.excludes_var.get().split(",") if s.strip())

        cfg = CollectConfig(
            dest_dir=Path(self.dest_dir_var.get().strip() or str(Path.home() / "Kovcheg_Backups")),
            bundle_name=self.bundle_name_var.get().strip() or f"Kovcheg_{get_hostname()}",
            selected_ids=selected_ids,
            custom_entries=selected_custom,
            selected_projects=selected_projects,
            max_mb=max_mb,
            extra_excludes=extra_excludes,
            make_zip=self.make_zip_var.get(),
            encrypt=encrypt,
            password=pwd,
            keep_unencrypted=self.keep_unencrypted_var.get(),
            include_secrets=self.include_secrets_var.get(),
            redact_env_secrets=self.redact_env_var.get(),
            sys_key=self.sys_key,
        )

        self._cancel_event.clear()
        self._set_busy(True)
        self.progress.configure(value=0)

        def worker() -> None:
            try:
                res = run_collection(
                    cfg,
                    log_cb=lambda m: self._log(self.log_box, m),
                    progress_cb=lambda v: self._post(self.progress.configure, value=v),
                    cancel_event=self._cancel_event,
                )
                if not res.cancelled and (res.bundle_dir / "ОТКРЫТЬ_АРХИВ.html").exists():
                    self._log(self.log_box, f"[PORTAL] {res.bundle_dir / 'ОТКРЫТЬ_АРХИВ.html'}")
            except Exception as exc:
                self._log(self.log_box, f"[ERR] {exc}")
            finally:
                if encrypt:
                    self._post(self.password_var.set, "")
                    self._post(self.password_confirm_var.set, "")
                self._post(self._set_busy, False)

        threading.Thread(target=worker, daemon=True).start()

    def _update_project_counter(self) -> None:
        selected_cnt = sum(1 for v in self.project_vars.values() if v.get())
        self.proj_status_var.set(f"Проектов выбрано: {selected_cnt}")

    def _add_project_scan_root(self) -> None:
        picked = filedialog.askdirectory(title="Выберите папку или диск для поиска проектов")
        if not picked:
            return
        if picked not in self.extra_project_roots:
            self.extra_project_roots.append(picked)
        self._start_project_scan()

    def _start_project_scan(self) -> None:
        if self._busy:
            return
        roots = list(self.extra_project_roots)
        self._cancel_event.clear()
        self._set_busy(True)
        for w in self.proj_inner.winfo_children():
            w.destroy()
        ttk.Label(self.proj_inner, text="Сканирование Cursor / VS Code и рабочих папок...", style="Muted.TLabel").pack(
            anchor="w", padx=4, pady=6
        )

        def worker() -> None:
            try:
                found = discover_user_projects(extra_roots=roots or None, cancel_event=self._cancel_event)
            except Exception as exc:
                found = []
                self._log(self.proj_log, f"[ERR] {exc}")

            def render() -> None:
                self.discovered_projects = found
                for w in self.proj_inner.winfo_children():
                    w.destroy()
                self.project_vars.clear()
                if not found:
                    ttk.Label(
                        self.proj_inner,
                        text="Проекты не найдены. Укажите дополнительную папку через «+ Папка для поиска...».",
                        style="Muted.TLabel",
                    ).pack(anchor="w", padx=4, pady=6)
                else:
                    for p in found:
                        var = tk.BooleanVar(value=True)
                        var.trace_add("write", lambda *_: self._update_project_counter())
                        self.project_vars[p["path"]] = var
                        row = ttk.Frame(self.proj_inner, style="Surface.TFrame")
                        row.pack(fill="x", pady=2, padx=2)
                        flags = []
                        if p.get("has_env"):
                            flags.append(".env")
                        if p.get("git_dirty"):
                            flags.append("dirty")
                        flag_txt = f"  [{' · '.join(flags)}]" if flags else ""
                        cb = ttk.Checkbutton(
                            row,
                            text=f"{p['name']} ({format_size(p.get('size_bytes', 0))}){flag_txt}",
                            variable=var,
                            style="Card.TCheckbutton",
                        )
                        cb.state(["!alternate"])
                        cb.pack(side="left", anchor="w")
                        ttk.Label(row, text=f"  {p['path']}", style="Muted.TLabel").pack(side="left", anchor="w")
                self._update_project_counter()
                self._set_busy(False)

            self._post(render)

        threading.Thread(target=worker, daemon=True).start()

    def _toggle_all_projects(self, state: bool) -> None:
        for var in self.project_vars.values():
            var.set(state)
        self._update_project_counter()

    def _confirm_projects_to_collect(self) -> None:
        self._update_project_counter()
        cnt = sum(1 for v in self.project_vars.values() if v.get())
        self._log(self.log_box, f"[RADAR] В общий сбор включено проектов: {cnt} (09_Projects/)")
        self._switch_page("collect")

    def _start_save_selected_projects(self) -> None:
        if self._busy:
            return
        chosen = [p for p in self.discovered_projects if self.project_vars.get(p["path"]) and self.project_vars[p["path"]].get()]
        if not chosen:
            messagebox.showwarning("Проекты", "Сначала найдите и отметьте нужные проекты.")
            return
        try:
            max_mb = max(0, int(self.max_mb_var.get().strip() or "0"))
        except ValueError:
            max_mb = 500
        dest_dir = Path(self.dest_dir_var.get().strip() or str(Path.home() / "Kovcheg_Backups"))
        bname = self.bundle_name_var.get().strip() or "Kovcheg"
        extra_excludes = tuple(s.strip() for s in self.excludes_var.get().split(",") if s.strip())

        self._cancel_event.clear()
        self._set_busy(True)
        self.proj_progress.configure(value=0)

        def worker() -> None:
            try:
                run_projects_export(
                    projects=chosen,
                    dest_dir=dest_dir,
                    bundle_name=bname,
                    max_mb=max_mb,
                    extra_excludes=extra_excludes,
                    log_cb=lambda m: self._log(self.proj_log, m),
                    progress_cb=lambda v: self._post(self.proj_progress.configure, value=v),
                    cancel_event=self._cancel_event,
                )
            except Exception as exc:
                self._log(self.proj_log, f"[ERR] {exc}")
            finally:
                self._post(self._set_busy, False)

        threading.Thread(target=worker, daemon=True).start()

    def _start_restore(self) -> None:
        if self._busy:
            return
        raw_src = self.restore_source_var.get().strip()
        if not raw_src:
            messagebox.showwarning("Источник", "Укажите папку архива или файл .kovcheg.")
            return
        cfg = RestoreConfig(
            source=Path(raw_src),
            dry_run=self.restore_dry_var.get(),
            password=self.restore_pwd_var.get(),
            conflict_mode=self.restore_conflict_var.get() or "backup",
        )
        self._cancel_event.clear()
        self._set_busy(True)
        self.restore_progress.configure(value=0)

        def worker() -> None:
            try:
                run_restore(
                    cfg,
                    log_cb=lambda m: self._log(self.restore_log, m),
                    progress_cb=lambda v: self._post(self.restore_progress.configure, value=v),
                    cancel_event=self._cancel_event,
                )
            except Exception as exc:
                self._log(self.restore_log, f"[ERR] {exc}")
            finally:
                self._post(self._set_busy, False)

        threading.Thread(target=worker, daemon=True).start()

    def _start_verify(self) -> None:
        if self._busy:
            return
        raw_src = self.restore_source_var.get().strip()
        if not raw_src:
            messagebox.showwarning("Источник", "Укажите папку архива или файл .kovcheg для проверки.")
            return
        pwd = self.restore_pwd_var.get()
        src = Path(raw_src)
        self._cancel_event.clear()
        self._set_busy(True)

        def worker() -> None:
            try:
                self._log(self.restore_log, f"[VERIFY] Проверка целостности: {src}")
                verify_bundle(src, password=pwd, log_cb=lambda m: self._log(self.restore_log, m), cancel_event=self._cancel_event)
            except Exception as exc:
                self._log(self.restore_log, f"[ERR] {exc}")
            finally:
                self._post(self._set_busy, False)

        threading.Thread(target=worker, daemon=True).start()

    def _resolve_apps_json(self, raw_src: str) -> Path | None:
        p = Path(raw_src.strip())
        if not raw_src.strip() or not p.exists():
            return None
        if p.is_file():
            return p
        for cand in (p / "06_System_Packages" / "installed_apps.json", p / "installed_apps.json"):
            if cand.is_file():
                return cand
        return None

    def _open_local_html(self, base: Path, rel_candidates: tuple[str, ...], title: str) -> None:
        base_r = base.resolve()
        for rel in rel_candidates:
            cand = (base_r / rel).resolve()
            if cand.is_file() and cand.suffix.lower() == ".html" and is_within_directory(base_r, cand):
                webbrowser.open(cand.as_uri())
                return
        messagebox.showinfo(title, f"Файл не найден в каталоге {base_r}.")

    def _open_portal_html(self) -> None:
        raw = self.diff_source_var.get().strip() or self.vault_dir_var.get().strip()
        if not raw:
            messagebox.showwarning("Источник", "Выберите папку архива.")
            return
        p = Path(raw)
        self._open_local_html(p.parent if p.is_file() else p, ("ОТКРЫТЬ_АРХИВ.html",), "Портал архива")

    def _open_html_checklist(self) -> None:
        raw = self.diff_source_var.get().strip()
        if not raw:
            messagebox.showwarning("Источник", "Выберите папку архива.")
            return
        p = Path(raw)
        self._open_local_html(
            p.parent if p.is_file() else p,
            ("06_System_Packages/МОИ_ПРОГРАММЫ.html", "МОИ_ПРОГРАММЫ.html"),
            "Чек-лист программ",
        )

    def _start_diff_apps(self) -> None:
        if self._busy:
            return
        json_path = self._resolve_apps_json(self.diff_source_var.get())
        if not json_path:
            messagebox.showwarning("Список программ", "Не найден installed_apps.json.")
            return
        self._set_busy(True)
        self._clear_and_write(self.diff_log, "[*] Сравнение установленных программ...\n")

        def worker() -> None:
            try:
                data = json.loads(json_path.read_text(encoding="utf-8"))
                old_apps = data.get("apps", [])
                missing, installed = compare_installed_apps(old_apps)
                lines = [
                    f"// Старый ПК: {data.get('hostname')} ({data.get('source_os')})",
                    f"Всего: {len(old_apps)} | Установлено: {len(installed)} | Осталось поставить: {len(missing)}",
                    "-" * 70,
                    "",
                    f"[-] Не установлено ({len(missing)}):",
                ]
                for idx, app in enumerate(missing, start=1):
                    ver = f" ({app['version']})" if app.get("version") else ""
                    lines.append(f"  {idx:>3}. {app['name']}{ver}")
                lines.append(f"\n[+] Уже установлено ({len(installed)}):")
                for idx, app in enumerate(installed, start=1):
                    lines.append(f"  {idx:>3}. {app['name']}")
                self._clear_and_write(self.diff_log, "\n".join(lines) + "\n")
            except Exception as exc:
                self._clear_and_write(self.diff_log, f"[ERR] {exc}\n")
            finally:
                self._post(self._set_busy, False)

        threading.Thread(target=worker, daemon=True).start()

    def _start_vault_search(self) -> None:
        if self._busy:
            return
        vdir = Path(self.vault_dir_var.get().strip()).expanduser()
        query = self.vault_query_var.get()
        if not vdir.is_dir():
            messagebox.showwarning("Хранилище", "Укажите существующую папку с архивами.")
            return
        self._set_busy(True)
        self._clear_and_write(self.diff_log, f"[*] Поиск по архивам в {vdir}...\n")

        def worker() -> None:
            try:
                hits = search_vault_archives(vdir, query)
                if not hits:
                    self._clear_and_write(self.diff_log, f"По запросу «{query}» ничего не найдено.\n")
                else:
                    self._clear_and_write(self.diff_log, "\n".join(hits) + "\n")
            except Exception as exc:
                self._clear_and_write(self.diff_log, f"[ERR] {exc}\n")
            finally:
                self._post(self._set_busy, False)

        threading.Thread(target=worker, daemon=True).start()


def launch_gui() -> int:
    if tk is None:
        print("Для графического окна требуется tkinter (например: sudo apt install python3-tk).", file=sys.stderr)
        print("Для консольного режима используйте: python3 -m kovcheg --help", file=sys.stderr)
        return 1
    if platform.system().lower() == "windows":
        try:
            import ctypes

            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f"Не удалось открыть графическое окно ({exc}).", file=sys.stderr)
        print("Для работы без дисплея используйте CLI: kovcheg --help", file=sys.stderr)
        return 1
    KovchegApp(root)
    root.mainloop()
    return 0
