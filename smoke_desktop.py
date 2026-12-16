"""Run on a desktop-capable test host."""
import tkinter as tk

from desktop import Desktop
from securelens import ROOT

root = tk.Tk()
root.withdraw()
ui = Desktop(root)
root.update()
assert len(ui.tree.get_children()) == 7
assert ui.result["rows"][0]["ip"] == "source-1"
assert "26 / 27 (96%)" in ui.stats.cget("text")
assert "Lines 27" in ui.diagnostics.details(ui.result)
assert "7 / 7" in ui.info.cget("text")
ui.query.set("source-2")
root.update()
assert len(ui.tree.get_children()) == 1
ui.query.set("")
ui.mode.set("Alerts only")
ui.filter_rows()
root.update()
assert len(ui.tree.get_children()) == 3
ui.mode.set("Success after failures")
ui.filter_rows()
root.update()
assert len(ui.tree.get_children()) == 1
ui.mode.set("All sources")
ui.sort_by("Events")
root.update()
assert [int(ui.tree.set(item, "Events")) for item in ui.tree.get_children()] == [8, 6, 5, 4, 1, 1, 1]
ui.sort_by("Events")
root.update()
assert [int(ui.tree.set(item, "Events")) for item in ui.tree.get_children()] == [1, 1, 1, 4, 5, 6, 8]
ui.threshold.set("2")
ui.load(ROOT / "windows.jsonl")
root.update()
assert ui.result["rows"][0]["follow"]["line"] == 3
assert not ui.diagnostics.skips
assert "2 / 2" in ui.info.cget("text")
ui.private.set(False)
ui.refresh()
root.update()
assert "learner" in ui.info.cget("text")
ui.private.set(True)
ui.refresh()
root.update()
assert "learner" not in ui.info.cget("text")
assert "account-1" in ui.info.cget("text")
ui.private.set(False)
ui.load(ROOT / "windows.jsonl")
assert ui.private.get() and "learner" not in ui.info.cget("text")
ui.toggle_language()
root.update()
assert ui.lang == "es" and "Archivo local" in ui.stats.cget("text")
assert ui.mode.get() == "Todos los orígenes"
ui.toggle_language()
root.update()
assert ui.lang == "en" and ui.mode.get() == "All sources"
ui.clear()
root.update()
assert ui.path is None and ui.result is None and not ui.tree.get_children()
assert not ui.diagnostics.matches and not ui.stats.cget("text")
root.destroy()
