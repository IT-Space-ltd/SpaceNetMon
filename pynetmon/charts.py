"""Lightweight canvas bandwidth chart: filled area series, grid, legend.
Redraws a few hundred line segments per tick - negligible CPU/GPU cost."""
import tkinter as tk

HISTORY = 240  # samples kept (at 2s default = 8 minutes)


def fmt_rate(bps):
    for unit in ("B/s", "KB/s", "MB/s", "GB/s"):
        if bps < 1024 or unit == "GB/s":
            if unit == "B/s" or bps == int(bps):
                return f"{int(bps)} {unit}"
            return f"{bps:.1f} {unit}"
        bps /= 1024
    return f"{int(bps)} GB/s"


class BandwidthChart:
    def __init__(self, parent, palette, height=180):
        self.pal = palette
        self.height = height
        self.rx = []  # bytes/sec samples
        self.tx = []
        self.canvas = tk.Canvas(parent, height=height, highlightthickness=0,
                                bg=palette["panel"], bd=0)
        self.canvas.pack(fill="both", expand=True, padx=2, pady=2)
        self.canvas.bind("<Configure>", lambda e: self.draw())
        self.cur_rx = 0.0
        self.cur_tx = 0.0

    def push(self, rx_rate, tx_rate):
        self.cur_rx, self.cur_tx = rx_rate, tx_rate
        self.rx.append(rx_rate)
        self.tx.append(tx_rate)
        if len(self.rx) > HISTORY:
            del self.rx[:-HISTORY]
            del self.tx[:-HISTORY]
        self.draw()

    def clear(self):
        self.canvas.delete("all")

    def draw(self):
        c = self.canvas
        c.delete("all")
        w = c.winfo_width()
        h = c.winfo_height()
        if w < 60 or h < 60:
            return
        pal = self.pal
        top, bottom, left, right = 30, 22, 74, 14
        pw, ph = w - left - right, h - top - bottom

        peak = max(max(self.rx, default=0), max(self.tx, default=0), 1024)
        # nice 1/2/5-step scale so grid labels are round numbers
        mag = 1.0
        while peak > mag * 10:
            mag *= 10
        scale_max = mag * 10
        for step in (1, 2, 5):
            if peak <= mag * step:
                scale_max = mag * step
                break

        # grid: 4 rows
        for i in range(5):
            y = top + ph - (ph * i / 4)
            c.create_line(left, y, left + pw, y, fill=pal["border"], width=1)
            val = scale_max * i / 4
            c.create_text(left - 6, y, text=fmt_rate(val), anchor="e",
                          fill=pal["subtext"], font=("", 8))
        c.create_text(left - 6, top - 16, text="download", anchor="w",
                      fill=pal["accent"], font=("", 10, "bold"))
        c.create_text(left + 80, top - 16, text="upload", anchor="w",
                      fill=pal["accent2"], font=("", 10, "bold"))
        c.create_text(left + pw, top - 16, anchor="e",
                      text=f"▼ {fmt_rate(self.cur_rx)}   ▲ {fmt_rate(self.cur_tx)}",
                      fill=pal["text"], font=("", 10, "bold"))

        for series, color, fill in ((self.rx, pal["accent"], pal["accent_fill"]),
                                    (self.tx, pal["accent2"], pal["accent2_fill"])):
            if len(series) < 2:
                continue
            n = len(series)
            step = pw / max(HISTORY - 1, 1)
            x0 = left + pw - step * (n - 1)
            pts = []
            for i, v in enumerate(series):
                pts += [x0 + i * step, top + ph - (v / scale_max) * ph]
            if len(pts) >= 4:
                c.create_polygon(x0, top + ph, *pts, x0 + (n - 1) * step, top + ph,
                                 fill=fill, outline="")
                c.create_line(*pts, fill=color, width=1, smooth=False)
