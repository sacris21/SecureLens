"""SecureLens desktop application. All analysis stays on this device."""
import json
import sys
import webbrowser

from securelens import read_log, Diagnostics, SAMPLE, analyze, redact, render, render_csv

COLS = ("Source", "Host", "Events", "Peak", "Finding")

UI_TEXT = {
    "en": {
        "subtitle": "   /   Authentication review",
        "lang_toggle": "Español",
        "open_log": "Open log",
        "example": "Example",
        "failures": "Failures",
        "seconds": "Seconds",
        "syslog_year": "Syslog year",
        "utc_offset": "UTC offset",
        "redact": "Redact",
        "apply": "Apply",
        "coverage": "Coverage",
        "search": "Search",
        "status": "Status",
        "mode_all": "All sources",
        "mode_alerts": "Alerts only",
        "mode_follow": "Success after failures",
        "html_pdf": "HTML / PDF",
        "csv": "CSV",
        "json": "JSON",
        "clear": "Clear",
        "col_source": "Source",
        "col_host": "Host",
        "col_events": "Events",
        "col_peak": "Peak",
        "col_finding": "Finding",
        "finding_follow": "Success after failures",
        "finding_first": "Repeated failures",
        "finding_below": "Below threshold",
        "cleared": "Cleared. Open a log or try Example.",
        "no_results": "No results. Check the format, filter and time settings.",
        "open_dialog": "Open an SSH log, .gz archive or Windows JSONL file",
        "coverage_title": "Analysis coverage",
        "analyze_error": "Could not analyze log",
        "save_csv": "Save filtered rows as CSV",
        "save_all": "Save all results",
        "file_exists_title": "File already exists",
        "file_exists_msg": "Choose a new file name.",
        "export_failed": "Export failed",
        "sample_label": "Example",
        "local_label": "Local log",
    },
    "es": {
        "subtitle": "   /   Revisión de accesos",
        "lang_toggle": "English",
        "open_log": "Abrir registro",
        "example": "Ejemplo",
        "failures": "Fallos",
        "seconds": "Segundos",
        "syslog_year": "Año syslog",
        "utc_offset": "Desfase UTC",
        "redact": "Ocultar datos",
        "apply": "Aplicar",
        "coverage": "Cobertura",
        "search": "Buscar",
        "status": "Estado",
        "mode_all": "Todos los orígenes",
        "mode_alerts": "Solo alertas",
        "mode_follow": "Acceso tras fallos",
        "html_pdf": "HTML / PDF",
        "csv": "CSV",
        "json": "JSON",
        "clear": "Borrar",
        "col_source": "Origen",
        "col_host": "Equipo",
        "col_events": "Eventos",
        "col_peak": "Pico",
        "col_finding": "Resultado",
        "finding_follow": "Acceso tras fallos",
        "finding_first": "Fallos repetidos",
        "finding_below": "Bajo el umbral",
        "cleared": "Borrado. Abre un registro o prueba Ejemplo.",
        "no_results": "Sin resultados. Revisa el formato, el filtro y la configuración horaria.",
        "open_dialog": "Abrir registro SSH, archivo .gz o Windows JSONL",
        "coverage_title": "Cobertura del análisis",
        "analyze_error": "No se pudo analizar el registro",
        "save_csv": "Guardar filas filtradas como CSV",
        "save_all": "Guardar todos los resultados",
        "file_exists_title": "El archivo ya existe",
        "file_exists_msg": "Elige un nombre de archivo nuevo.",
        "export_failed": "Error al exportar",
        "sample_label": "Ejemplo",
        "local_label": "Archivo local",
    },
}

SKIP_REASONS_ES = {
    "Blank line": "Línea vacía",
    "Unsupported event": "Evento no admitido",
    "Unsupported format or event": "Formato o evento no admitido",
    "Missing or invalid fields": "Campos ausentes o inválidos",
    "Invalid JSON": "JSON inválido",
    "Invalid timestamp or missing timezone": "Fecha inválida o sin zona horaria",
    "Invalid IP address": "Dirección IP inválida",
    "Classic syslog needs year and UTC offset": "El syslog clásico requiere año y desfase UTC",
    "Local or service Windows event": "Evento local o de servicio de Windows",
}

MODE_KEY_BY_LABEL = {
    label: key
    for lang_map in UI_TEXT.values()
    for key, label in (
        ("mode_all", lang_map["mode_all"]),
        ("mode_alerts", lang_map["mode_alerts"]),
        ("mode_follow", lang_map["mode_follow"]),
    )
}


def normalize_mode(value):
    """Map either English or Spanish status filter labels to canonical keys."""
    return MODE_KEY_BY_LABEL.get(value, "mode_all")


def format_coverage_summary(lang, report, diagnostics):
    """Format single-line coverage summary in English or Spanish."""
    if lang != "es":
        return diagnostics.summary(report)
    valid = report["accepted"] + report["failed"]
    total = valid + report["skipped"]
    if not total:
        return "Archivo vacío. No hay eventos para revisar."
    percent = round(valid * 100 / total)
    label = "<100" if percent == 100 and valid < total else str(percent)
    if valid and not percent:
        label = "<1"
    return f"Cobertura: {valid} / {total} ({label}%)"


def format_coverage_details(lang, report, diagnostics):
    """Format full coverage breakdown dialog text without exposing raw lines."""
    if lang != "es":
        return diagnostics.details(report)
    parts = [format_coverage_summary("es", report, diagnostics)]
    for reason, (count, lines) in diagnostics.skips.items():
        translated = SKIP_REASONS_ES.get(reason, reason)
        parts.append(f"{translated}: {count} · Líneas " + ", ".join(map(str, lines)))
    if diagnostics.skips:
        parts.append("Hasta 10 números de línea por motivo. Revisa las líneas omitidas en local.")
    return "\n".join(parts)


def format_stats(lang, is_sample, report, diagnostics):
    """Format the status bar summary in the selected language."""
    strings = UI_TEXT[lang]
    title = strings["sample_label"] if is_sample else strings["local_label"]
    flagged = sum(bool(r["first"]) for r in report["rows"])
    cov = format_coverage_summary(lang, report, diagnostics)
    if lang == "es":
        return (f"{title}     /     {flagged} con alerta     ·     "
                f"{report['failed']} fallos     ·     {report['accepted']} accesos"
                f"     ·     {report['skipped']} omitidas   ·   {cov}")
    return (f"{title}     /     {flagged} flagged     ·     "
            f"{report['failed']} failed     ·     {report['accepted']} accepted"
            f"     ·     {report['skipped']} skipped   ·   {cov}")


def format_inspection(lang, row, diagnostics):
    """Format the bottom detail panel for a selected source row."""
    if lang == "es":
        parts = ["Verifica los registros originales antes de sacar conclusiones."]
        if row["first"]:
            parts.append(f"Primera alerta a las {row['first']['time']} · Líneas {row['first']['evidence'][:12]}")
        if row["follow"]:
            follow = row["follow"]
            parts.append(f"Acceso correcto de {follow['user']} en línea {follow['line']}"
                         f" · Fallos previos (primeros 12) {follow['evidence'][:12]}")
            same = diagnostics.matches.get(follow["line"])
            parts.append("Usuario de acceso desconocido." if same is None else
                         f"Coincidencias exactas de usuario: {same} / {len(follow['evidence'])} fallos. Una IP puede ser compartida.")
        return "\n".join(parts)
    parts = ["Verify the original records before drawing conclusions."]
    if row["first"]:
        parts.append(f"First alert at {row['first']['time']} · Lines {row['first']['evidence'][:12]}")
    if row["follow"]:
        follow = row["follow"]
        parts.append(f"Accepted login for {follow['user']} on line {follow['line']}"
                     f" · Prior failures (first 12) {follow['evidence'][:12]}")
        same = diagnostics.matches.get(follow["line"])
        parts.append("Login username unknown." if same is None else
                     f"Exact username matches: {same} / {len(follow['evidence'])} failures. IPs can be shared.")
    return "\n".join(parts)


if __name__ == "__main__" and sys.argv[1:] == ["--check-data"]:
    # Exercise both packaged resources without loading Tk or user files.
    example = redact(analyze(read_log(SAMPLE)))
    if example["failed"] != 22 or not render(example):
        raise SystemExit("SecureLens example check failed")
    raise SystemExit(0)

if __name__ == "__main__" and sys.argv[1:] == ["--check-i18n"]:
    diag = Diagnostics()
    sample_report = redact(analyze(read_log(SAMPLE), diagnostics=diag))
    for language in ("en", "es"):
        assert set(UI_TEXT[language]) == set(UI_TEXT["en"])
        assert normalize_mode(UI_TEXT[language]["mode_alerts"]) == "mode_alerts"
        assert "26 / 27 (96%)" in format_stats(language, True, sample_report, diag)
        assert "27" in format_coverage_details(language, sample_report, diag)
        assert "7 / 7" in format_inspection(language, sample_report["rows"][0], diag)
    raise SystemExit(0)

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except ImportError:
    if __name__ != "__main__":
        raise
    raise SystemExit("SecureLens needs Tk. On Debian/Ubuntu install python3-tk. "
                     "For terminal use securelens-cli or python3 securelens.py.") from None

BG, PANEL, FG, MUTED, ACCENT = "#0b1626", "#162940", "#f0f7ff", "#b2c7dc", "#6aead1"


class Desktop:
    def __init__(self, root, lang="en"):
        self.root = root
        self.lang = lang if lang in UI_TEXT else "en"
        root.title("SecureLens  ·  0.3.2")
        root.geometry("1000x720")
        root.minsize(800, 620)
        root.configure(bg=BG)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                        foreground=FG, rowheight=30, borderwidth=0)
        style.configure("Treeview.Heading", foreground=FG, background="#24405b")
        style.map("Treeview", background=[("selected", "#24655f")])
        style.configure("TButton", background=ACCENT, foreground=BG, padding=8)
        style.map("TButton", background=[("active", "#acf7eb")])
        style.configure("TCheckbutton", background=BG, foreground=FG)
        style.map("TCheckbutton", background=[("active", BG)])
        style.configure("TCombobox", fieldbackground=PANEL, background="#24405b", foreground=FG)
        style.map("TCombobox", fieldbackground=[("readonly", PANEL)], foreground=[("readonly", FG)])
        self.field_labels = []
        header = self.line()
        self.label(header, "SecureLens", 23, ACCENT)
        self.subtitle_lbl = self.label(header, "", 14)
        self.lang_btn = self.button(header, "", self.toggle_language)
        self.open_btn = self.button(header, "", self.open_file)
        self.example_btn = self.button(header, "", lambda: self.load(SAMPLE))
        controls = self.line()
        self.threshold = self.field(controls, "failures", "5")
        self.window = self.field(controls, "seconds", "300")
        self.year = self.field(controls, "syslog_year", "")
        self.offset = self.field(controls, "utc_offset", "")
        self.private = tk.BooleanVar(value=True)
        self.redact_check = ttk.Checkbutton(controls, text="", variable=self.private,
                                            command=self.refresh)
        self.redact_check.pack(side="left", padx=6)
        self.apply_btn = self.button(controls, "", self.refresh)
        status = self.line()
        self.coverage_btn = self.button(status, "", self.show_coverage)
        self.stats = self.label(status, "", 11, ACCENT)
        toolbar = self.line()
        self.query = self.field(toolbar, "search", "", 18)
        self.query.trace_add("write", self.filter_rows)
        self.status_lbl = self.label(toolbar, "")
        self.mode = tk.StringVar(value=UI_TEXT[self.lang]["mode_all"])
        self.mode_combo = ttk.Combobox(toolbar, textvariable=self.mode, state="readonly", width=20)
        self.mode_combo.pack(side="left", padx=4)
        self.mode_combo.bind("<<ComboboxSelected>>", self.filter_rows)
        self.html_btn = self.button(toolbar, "", lambda: self.export("html"))
        self.csv_btn = self.button(toolbar, "", lambda: self.export("csv"))
        self.json_btn = self.button(toolbar, "", lambda: self.export("json"))
        self.clear_btn = self.button(toolbar, "", self.clear)
        root.bind("<Control-l>", self.clear)
        self.info = tk.Label(root, text="", bg=PANEL, fg=FG, justify="left",
                             anchor="w", padx=15, pady=10, wraplength=745)
        self.info.pack(side="bottom", fill="x", padx=22, pady=16)
        table = self.line(True)
        self.sort_col = None
        self.sort_desc = True
        self.visible_rows = []
        self.tree = ttk.Treeview(table, columns=COLS, show="headings", selectmode="browse")
        for name, width in zip(COLS, (200, 150, 70, 65, 225)):
            self.tree.heading(name, text=name, anchor="w",
                              command=lambda col=name: self.sort_by(col))
            self.tree.column(name, width=width, minwidth=40)
        scroll = ttk.Scrollbar(table, command=self.tree.yview)
        scroll.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.inspect)
        self.path = SAMPLE
        self.result = None
        self.diagnostics = Diagnostics()
        self.apply_language(refresh_view=False)
        self.load(SAMPLE)

    def line(self, stretch=False):
        frame = tk.Frame(self.root, bg=BG)
        frame.pack(fill="both" if stretch else "x", expand=stretch, padx=22, pady=9)
        return frame

    @staticmethod
    def label(parent, text, size=11, color=MUTED):
        widget = tk.Label(parent, text=text, bg=BG, fg=color, font=("Helvetica", size))
        widget.pack(side="left", padx=3)
        return widget

    @staticmethod
    def button(parent, text, command):
        btn = ttk.Button(parent, text=text, command=command)
        btn.pack(side="right", padx=4)
        return btn

    def field(self, parent, key, value, width=7):
        lbl = self.label(parent, UI_TEXT[self.lang][key])
        self.field_labels.append((lbl, key))
        var = tk.StringVar(value=value)
        tk.Entry(parent, textvariable=var, width=width, bg=PANEL, fg=FG,
                 insertbackground=FG, relief="flat", highlightthickness=1,
                 highlightbackground="#41607b").pack(side="left", padx=4, ipady=5)
        return var

    def tr(self, key):
        return UI_TEXT[self.lang][key]

    def toggle_language(self):
        self.lang = "es" if self.lang == "en" else "en"
        self.apply_language(refresh_view=True)

    def apply_language(self, refresh_view=True):
        s = UI_TEXT[self.lang]
        self.subtitle_lbl.config(text=s["subtitle"])
        self.lang_btn.config(text=s["lang_toggle"])
        self.open_btn.config(text=s["open_log"])
        self.example_btn.config(text=s["example"])
        for lbl, key in self.field_labels:
            lbl.config(text=s[key])
        self.redact_check.config(text=s["redact"])
        self.apply_btn.config(text=s["apply"])
        self.coverage_btn.config(text=s["coverage"])
        self.status_lbl.config(text=s["status"])
        current_mode = normalize_mode(self.mode.get())
        self.mode_combo.configure(values=(s["mode_all"], s["mode_alerts"], s["mode_follow"]))
        self.mode.set(s[current_mode])
        self.html_btn.config(text=s["html_pdf"])
        self.csv_btn.config(text=s["csv"])
        self.json_btn.config(text=s["json"])
        self.clear_btn.config(text=s["clear"])
        for col, key in zip(COLS, ("col_source", "col_host", "col_events", "col_peak", "col_finding")):
            self.tree.heading(col, text=s[key])
        if not refresh_view:
            return
        if self.path is None:
            self.info.config(text=s["cleared"])
            return
        if self.result is not None:
            self.stats.config(text=format_stats(self.lang, self.path == SAMPLE, self.result, self.diagnostics))
            self.filter_rows()

    def open_file(self):
        path = filedialog.askopenfilename(title=self.tr("open_dialog"))
        if path:
            self.load(path)

    def load(self, path):
        self.private.set(True)
        self.path = path
        self.refresh()

    def show_coverage(self):
        if self.result is not None:
            messagebox.showinfo(self.tr("coverage_title"),
                                format_coverage_details(self.lang, self.result, self.diagnostics))

    def clear(self, *_):
        self.path = None
        self.private.set(True)
        self.refresh()

    def refresh(self):
        self.diagnostics = Diagnostics()
        self.result = None
        self.visible_rows = []
        self.sort_col = None
        self.sort_desc = True
        self.stats.config(text="")
        self.query.set("")
        self.mode.set(self.tr("mode_all"))
        if self.path is None:
            self.info.config(text=self.tr("cleared"))
            return
        try:
            year = int(self.year.get()) if self.year.get() else None
            report = analyze(read_log(self.path), int(self.threshold.get()), int(self.window.get()),
                             diagnostics=self.diagnostics, year=year, offset=self.offset.get() or None)
            self.result = redact(report) if self.private.get() else report
        except (ValueError, OSError) as exc:
            messagebox.showerror(self.tr("analyze_error"), str(exc))
            return
        self.stats.config(text=format_stats(self.lang, self.path == SAMPLE, report, self.diagnostics))
        self.filter_rows()

    def sort_by(self, col):
        if self.sort_col == col:
            self.sort_desc = not self.sort_desc
        else:
            self.sort_col = col
            self.sort_desc = col in ("Events", "Peak", "Finding")
        self.filter_rows()

    def filter_rows(self, *_):
        self.tree.delete(*self.tree.get_children())
        self.visible_rows = []
        self.info.config(text=self.tr("no_results"))
        if not self.result:
            return
        query = self.query.get().lower()
        mode_key = normalize_mode(self.mode.get())
        indexed = []
        for i, row in enumerate(self.result["rows"]):
            if query not in (row["ip"] + " " + row["host"]).lower():
                continue
            if mode_key == "mode_alerts" and not row["first"]:
                continue
            if mode_key == "mode_follow" and not row["follow"]:
                continue
            indexed.append((i, row))
        if self.sort_col is not None:
            key_map = {
                "Source": lambda item: item[1]["ip"].lower(),
                "Host": lambda item: item[1]["host"].lower(),
                "Events": lambda item: item[1]["count"],
                "Peak": lambda item: item[1]["peak"],
                "Finding": lambda item: (2 if item[1]["follow"] else 1 if item[1]["first"] else 0, item[1]["peak"]),
            }
            indexed.sort(key=key_map[self.sort_col], reverse=self.sort_desc)
        self.visible_rows = [row for _, row in indexed]
        for i, row in indexed:
            status = (self.tr("finding_follow") if row["follow"] else
                      self.tr("finding_first") if row["first"] else self.tr("finding_below"))
            self.tree.insert("", "end", iid=str(i), values=(
                row["ip"], row["host"], row["count"], row["peak"], status))
        children = self.tree.get_children()
        if children:
            self.tree.selection_set(children[0])
            self.inspect()

    def inspect(self, *_):
        selection = self.tree.selection()
        if not selection or not self.result:
            return
        row = self.result["rows"][int(selection[0])]
        self.info.config(text=format_inspection(self.lang, row, self.diagnostics))

    def export(self, kind):
        if not self.result:
            return
        if kind == "csv" and not self.visible_rows:
            return
        ext = "." + kind
        title = self.tr("save_csv") if kind == "csv" else self.tr("save_all")
        path = filedialog.asksaveasfilename(title=title, defaultextension=ext,
                                           initialfile="SecureLens" + ext)
        if not path:
            return
        try:
            from pathlib import Path
            import os
            payload = (json.dumps(self.result, indent=2) if kind == "json" else
                       "\ufeff" + render_csv(self.visible_rows) if kind == "csv" else
                       render(self.result))
            with open(path, "x", encoding="utf8", newline="" if kind == "csv" else None,
                      opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
                stream.write(payload)
            if kind == "html":
                webbrowser.open(Path(path).resolve().as_uri())
        except FileExistsError:
            messagebox.showerror(self.tr("file_exists_title"), self.tr("file_exists_msg"))
        except OSError as exc:
            messagebox.showerror(self.tr("export_failed"), str(exc))


if __name__ == "__main__":
    launch_lang = "es" if sys.argv[1:] == ["--lang", "es"] else "en"
    try:
        window = tk.Tk()
    except tk.TclError as exc:
        print(f"SecureLens could not open a graphical session ({exc}). "
              "Try securelens-cli --redact --json or python3 securelens.py --redact --json.",
              file=sys.stderr)
        raise SystemExit(2) from None
    if sys.argv[1:] == ["--self-test"]:
        window.withdraw()
        # A modal error would otherwise hang a non-interactive check.
        def fail(title, message):
            raise RuntimeError(f"{title}: {message}")
        messagebox.showerror = fail
        app = Desktop(window)
        window.update()
        if not app.private.get() or len(app.tree.get_children()) != 7:
            raise SystemExit(1)
        window.destroy()
    else:
        app = Desktop(window, lang=launch_lang)
        window.mainloop()
