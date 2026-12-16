"""SecureLens desktop application. All analysis stays on this device."""
import json
import sys
import webbrowser

from securelens import read_log, Diagnostics, SAMPLE, analyze, redact, render, render_csv

if __name__ == "__main__" and sys.argv[1:] == ["--check-data"]:
    # Exercise both packaged resources without loading Tk or user files.
    example = redact(analyze(read_log(SAMPLE)))
    if example["failed"] != 22 or not render(example):
        raise SystemExit("SecureLens example check failed")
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
    def __init__(self, root):
        self.root = root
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
        header = self.line()
        self.label(header, "SecureLens", 23, ACCENT)
        self.label(header, "   /   Authentication review", 14)
        self.button(header, "Open log", self.open_file)
        self.button(header, "Example", lambda: self.load(SAMPLE))
        controls = self.line()
        self.threshold = self.field(controls, "Failures", "5")
        self.window = self.field(controls, "Seconds", "300")
        self.year = self.field(controls, "Syslog year", "")
        self.offset = self.field(controls, "UTC offset", "")
        self.private = tk.BooleanVar(value=True)
        ttk.Checkbutton(controls, text="Redact", variable=self.private,
                        command=self.refresh).pack(side="left", padx=6)
        self.button(controls, "Apply", self.refresh)
        status = self.line()
        self.button(status, "Coverage", self.show_coverage)
        self.stats = self.label(status, "", 11, ACCENT)
        toolbar = self.line()
        self.query = self.field(toolbar, "Search", "", 18)
        self.query.trace_add("write", self.filter_rows)
        self.label(toolbar, "Status")
        self.mode = tk.StringVar(value="All sources")
        combo = ttk.Combobox(toolbar, textvariable=self.mode, state="readonly", width=20,
                             values=("All sources", "Alerts only", "Success after failures"))
        combo.pack(side="left", padx=4)
        combo.bind("<<ComboboxSelected>>", self.filter_rows)
        self.button(toolbar, "HTML / PDF", lambda: self.export("html"))
        self.button(toolbar, "CSV", lambda: self.export("csv"))
        self.button(toolbar, "JSON", lambda: self.export("json"))
        self.button(toolbar, "Clear", self.clear)
        root.bind("<Control-l>", self.clear)
        self.info = tk.Label(root, text="", bg=PANEL, fg=FG, justify="left",
                             anchor="w", padx=15, pady=10, wraplength=745)
        self.info.pack(side="bottom", fill="x", padx=22, pady=16)
        table = self.line(True)
        cols = ("Source", "Host", "Events", "Peak", "Finding")
        self.sort_col = None
        self.sort_desc = True
        self.visible_rows = []
        self.tree = ttk.Treeview(table, columns=cols, show="headings", selectmode="browse")
        for name, width in zip(cols, (200, 150, 70, 65, 225)):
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
        ttk.Button(parent, text=text, command=command).pack(side="right", padx=4)

    def field(self, parent, title, value, width=7):
        self.label(parent, title)
        var = tk.StringVar(value=value)
        tk.Entry(parent, textvariable=var, width=width, bg=PANEL, fg=FG,
                 insertbackground=FG, relief="flat", highlightthickness=1,
                 highlightbackground="#41607b").pack(side="left", padx=4, ipady=5)
        return var

    def open_file(self):
        path = filedialog.askopenfilename(title="Open an SSH log, .gz archive or Windows JSONL file")
        if path:
            self.load(path)

    def load(self, path):
        self.private.set(True)
        self.path = path
        self.refresh()

    def show_coverage(self):
        if self.result is not None:
            messagebox.showinfo("Analysis coverage", self.diagnostics.details(self.result))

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
        self.mode.set("All sources")
        if self.path is None:
            self.info.config(text="Cleared. Open a log or try Example.")
            return
        try:
            year = int(self.year.get()) if self.year.get() else None
            report = analyze(read_log(self.path), int(self.threshold.get()), int(self.window.get()),
                                 diagnostics=self.diagnostics, year=year, offset=self.offset.get() or None)
            self.result = redact(report) if self.private.get() else report
        except (ValueError, OSError) as exc:
            messagebox.showerror("Could not analyze log", str(exc))
            return
        title = "Example" if self.path == SAMPLE else "Local log"
        flagged = sum(bool(r["first"]) for r in report["rows"])
        self.stats.config(text=f"{title}     /     {flagged} flagged     ·     "
                          f"{report['failed']} failed     ·     {report['accepted']} accepted"
                          f"     ·     {report['skipped']} skipped   ·   {self.diagnostics.summary(report)}")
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
        self.info.config(text="No results. Check the format, filter and time settings.")
        if not self.result:
            return
        query = self.query.get().lower()
        mode = self.mode.get()
        indexed = []
        for i, row in enumerate(self.result["rows"]):
            if query not in (row["ip"] + " " + row["host"]).lower():
                continue
            if mode == "Alerts only" and not row["first"]:
                continue
            if mode == "Success after failures" and not row["follow"]:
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
            status = ("Success after failures" if row["follow"] else
                      "Repeated failures" if row["first"] else "Below threshold")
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
        parts = ["Verify the original records before drawing conclusions."]
        if row["first"]:
            parts.append(f"First alert at {row['first']['time']} · Lines {row['first']['evidence'][:12]}")
        if row["follow"]:
            follow = row["follow"]
            parts.append(f"Accepted login for {follow['user']} on line {follow['line']}"
                         f" · Prior failures (first 12) {follow['evidence'][:12]}")
            same = self.diagnostics.matches.get(follow["line"])
            parts.append("Login username unknown." if same is None else
                         f"Exact username matches: {same} / {len(follow['evidence'])} failures. IPs can be shared.")
        self.info.config(text="\n".join(parts))

    def export(self, kind):
        if not self.result:
            return
        if kind == "csv" and not self.visible_rows:
            return
        ext = "." + kind
        title = "Save filtered rows as CSV" if kind == "csv" else "Save all results"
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
            messagebox.showerror("File already exists", "Choose a new file name.")
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc))


if __name__ == "__main__":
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
        app = Desktop(window)
        window.mainloop()
