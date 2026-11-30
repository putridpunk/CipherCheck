"""ANALYZE tab: type a password, see a plain-language verdict."""

from __future__ import annotations

import math
import tkinter as tk
from pathlib import Path
from tkinter import filedialog

from .. import report
from ..analyzer import analyze
from ..friendly import FriendlyReport, explain, generate_passphrase, generate_password, strengthen
from .theme import DARKER, DIM, GREEN, PANEL, RED, TIP
from .widgets import UI

# A comparison chart of the three crack times is drawn on a log scale, capped at this
# many seconds (about 32 million years): past that, more strength just fills the bar.
CHART_MAX_SECONDS = 1e15

CLIPBOARD_WIPE_MS = 30_000


class AnalyzeTab:
    def __init__(self, ui: UI, page: tk.Frame):
        self.ui = ui
        self._status_job: str | None = None

        self.prompt = ui.label(page, size=11, color=DIM)
        self.prompt.pack(fill="x", padx=30, pady=(10, 4))
        row = tk.Frame(page, bg=PANEL)
        row.pack(fill="x", padx=30)
        self.var = tk.StringVar()
        self.entry = ui.entry(row, self.var, 16, show="•")
        self.entry.pack(side="left", fill="x", expand=True, ipady=7)
        self.show_btn = ui.button(row, self.toggle_show, width=9)
        self.show_btn.pack(side="left", padx=(8, 0))
        self.var.trace_add("write", lambda *_: self.refresh())

        self.privacy = ui.label(page, size=9, color=DIM, wraplength=600)
        self.privacy.pack(pady=(6, 0))

        self.profile_prompt = ui.label(page, size=9, color=DIM, wraplength=600, justify="center")
        self.profile_prompt.pack(fill="x", padx=30, pady=(8, 2))
        self.profile_var = tk.StringVar()
        self.profile_entry = ui.entry(page, self.profile_var, 16)
        self.profile_entry.pack(fill="x", padx=30, ipady=5)
        self.profile_var.trace_add("write", lambda *_: self.refresh())

        gen_row = ui.button_row(page)
        gen_row.frame.pack(pady=(10, 2))
        self.gen_btn = gen_row.button(self.generate)
        self.phrase_btn = gen_row.button(self.generate_phrase)
        act_row = ui.button_row(page)
        act_row.frame.pack()
        self.copy_btn = act_row.button(self.copy)
        self.clear_btn = act_row.button(lambda: self.var.set(""))
        self.save_btn = act_row.button(self.save_report)
        self.status = ui.label(page, size=10, wraplength=600)
        self.status.pack(pady=(4, 0))

        self.verdict = ui.label(page, size=28, bold=True)
        self.verdict.pack(pady=(6, 4))
        self.bar = tk.Canvas(page, width=600, height=16, bg=PANEL, highlightthickness=0)
        self.bar.pack()
        self.headline = ui.label(page, size=12, wraplength=600, justify="center")
        self.headline.pack(pady=(8, 2))
        self.crack = ui.label(page, size=10, color=DIM, wraplength=600, justify="center")
        self.crack.pack()
        self.crack_chart = tk.Canvas(page, width=600, height=58, bg=PANEL, highlightthickness=0)
        self.crack_chart.pack(pady=(6, 0))
        self.text = ui.text_view(page, pady=(10, 16))

    def focus(self) -> None:
        self.entry.focus_set()

    def clear(self) -> None:
        self.var.set("")

    def apply_language(self) -> None:
        ui = self.ui
        self.prompt.config(text=ui.tr("prompt"), anchor="center")
        self.privacy.config(text=ui.tr("privacy"))
        self.profile_prompt.config(text=ui.tr("profile_prompt"), anchor="center")
        self.gen_btn.config(text=ui.tr("gen"))
        self.phrase_btn.config(text=ui.tr("phrase_btn"))
        self.copy_btn.config(text=ui.tr("copy"))
        self.clear_btn.config(text=ui.tr("clear"))
        self.save_btn.config(text=ui.tr("save_report"))
        self._refresh_show_btn()
        self.status.config(text="")
        self.refresh()

    # ----- behaviour -----
    def _refresh_show_btn(self) -> None:
        shown = self.entry.cget("show") == ""
        self.show_btn.config(text=self.ui.tr("hide" if shown else "show"))

    def toggle_show(self) -> None:
        shown = self.entry.cget("show") == ""
        self.entry.config(show="•" if shown else "")
        self._refresh_show_btn()

    def say(self, key: str, **kw) -> None:
        if self._status_job:
            self.ui.root.after_cancel(self._status_job)
        self.status.config(text="> " + self.ui.tr(key, **kw))
        self._status_job = self.ui.root.after(6000, lambda: self.status.config(text=""))

    def generate(self) -> None:
        """Empty field: new strong password. Otherwise: a strong version of the user's."""
        current = self.var.get()
        if not current:
            self.var.set(generate_password(16))
            msg = "st_generated"
        else:
            stronger = strengthen(current)
            if stronger == current:  # already strong: ask before replacing it
                if self.ui.ask_yes_no("dlg_strong"):
                    self.var.set(generate_password(16))
                    msg = "st_generated"
                else:
                    msg = "st_already"
            else:
                self.var.set(stronger)
                msg = "st_similar"
        if self.entry.cget("show") != "":
            self.toggle_show()
        self.say(msg)

    def generate_phrase(self) -> None:
        self.var.set(generate_passphrase(5))
        if self.entry.cget("show") != "":
            self.toggle_show()
        self.say("st_passphrase")

    def copy(self) -> None:
        pw = self.var.get()
        if not pw:
            self.say("st_empty")
            return
        root = self.ui.root
        root.clipboard_clear()
        root.clipboard_append(pw)
        self.say("st_copied")

        def wipe() -> None:
            try:
                if root.clipboard_get() == pw:
                    root.clipboard_clear()
            except tk.TclError:
                pass
        root.after(CLIPBOARD_WIPE_MS, wipe)

    def save_report(self) -> None:
        pw = self.var.get()
        if not pw:
            self.say("st_empty")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".html", initialfile="ciphercheck-report",
            filetypes=[("HTML", "*.html"), ("Text", "*.txt"), ("JSON", "*.json")])
        if not path:
            return
        fmt = Path(path).suffix.lstrip(".").lower()
        profile = [t for t in self.profile_var.get().split(",") if t.strip()] or None
        try:  # the report never contains the password
            report.write_report(analyze(pw, profile=profile), path,
                                fmt if fmt in report.RENDERERS else "txt")
        except OSError as exc:
            self.status.config(text=f"> {exc}")
            return
        self.say("st_report", path=path)

    # ----- rendering -----
    def _draw_bar(self, level: int, color: str) -> None:
        self.bar.delete("all")
        seg, gap = 28, 2
        for i in range(20):
            self.bar.create_rectangle(i * (seg + gap), 0, i * (seg + gap) + seg, 16,
                                      fill=color if i < level * 4 else DARKER, outline="")

    def _draw_crack_chart(self, r: FriendlyReport | None) -> None:
        """A small log-scale bar chart comparing the three crack-time models, so the gap
        between a fast and a slow hash (or an online login) is visible at a glance."""
        c = self.crack_chart
        c.delete("all")
        if r is None:
            return
        ui = self.ui
        fam = ui.family
        rows = [(ui.tr("chart_fast"), r.crack_seconds, RED),
                (ui.tr("chart_slow"), r.crack_seconds_slow, TIP),
                (ui.tr("chart_online"), r.crack_seconds_online, GREEN)]
        label_w, right_margin = 110, 10
        bar_x0 = label_w
        bar_max_w = 600 - label_w - right_margin
        max_log = math.log10(CHART_MAX_SECONDS)
        for i, (label, seconds, color) in enumerate(rows):
            y = i * 18
            frac = 0.0 if seconds <= 1 else min(1.0, math.log10(seconds + 1) / max_log)
            width = max(2, int(bar_max_w * frac))
            c.create_text(0, y + 9, anchor="w", text=label, fill=DIM, font=(fam, ui.size(8)))
            c.create_rectangle(bar_x0, y + 2, bar_x0 + width, y + 16, fill=color, outline="")

    def refresh(self) -> None:
        ui, pw = self.ui, self.var.get()
        if not pw:
            self.verdict.config(text="—", fg=DIM)
            self._draw_bar(0, DIM)
            self.headline.config(text=ui.tr("idle_headline"), fg=DIM)
            self.crack.config(text="")
            self._draw_crack_chart(None)
            ui.write(self.text, [("idle", ui.tr("idle_1")), ("idle", ""), ("idle", ui.tr("idle_2"))])
            return
        profile = [t for t in self.profile_var.get().split(",") if t.strip()] or None
        r = explain(analyze(pw, profile=profile), ui.lang)
        self.verdict.config(text=r.verdict, fg=r.color)
        self._draw_bar(r.level, r.color)
        self.headline.config(text=r.headline, fg=r.color)
        self.crack.config(text="\n".join([
            ui.tr("crack", time=r.crack_time),
            ui.tr("crack_slow", time=r.crack_time_slow),
            ui.tr("crack_online", time=r.crack_time_online),
        ]))
        self._draw_crack_chart(r)
        lines: list[tuple[str, str]] = []
        if r.bad:
            lines += [("head", ui.tr("hdr_bad"))] + [("bad", f" [-] {x}") for x in r.bad]
        if r.good:
            lines += [("head", ui.tr("hdr_good"))] + [("good", f" [+] {x}") for x in r.good]
        if r.tips:
            lines += [("head", ui.tr("hdr_tips"))] + [("tip", f" [>] {x}") for x in r.tips]
        ui.write(self.text, lines)
