"""Lightweight QPainter A-Z letter frequency bar chart widget."""

from __future__ import annotations

import string
from typing import Any

from PyQt5.QtCore import QRectF, Qt
from PyQt5.QtGui import QColor, QFont, QPainter, QPen
from PyQt5.QtWidgets import QSizePolicy, QWidget


class FrequencyChartWidget(QWidget):
    """Render an A-Z character frequency percentage bar chart using QPainter."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._frequencies: dict[str, float] = {ch: 0.0 for ch in string.ascii_uppercase}
        self._counts: dict[str, int] = {ch: 0 for ch in string.ascii_uppercase}
        self._total_letters: int = 0
        self.setMinimumHeight(210)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)

    def set_frequency_data(self, payload: dict[str, Any] | list[dict[str, Any]]) -> None:
        """Accept API frequency payload or A-Z mapping and repaint the chart."""
        freqs: dict[str, float] = {ch: 0.0 for ch in string.ascii_uppercase}
        counts: dict[str, int] = {ch: 0 for ch in string.ascii_uppercase}
        total = 0

        if isinstance(payload, dict) and "frequencies" in payload:
            total = int(payload.get("total_letters") or 0)
            items = payload.get("frequencies") or []
            for item in items:
                if not isinstance(item, dict):
                    continue
                ch = str(item.get("char", "")).upper()
                if ch in freqs:
                    freqs[ch] = float(item.get("percent", 0.0))
                    counts[ch] = int(item.get("count", 0))
        elif isinstance(payload, list):
            for item in payload:
                if not isinstance(item, dict):
                    continue
                ch = str(item.get("char", "")).upper()
                if ch in freqs:
                    freqs[ch] = float(item.get("percent", 0.0))
                    counts[ch] = int(item.get("count", 0))
                    total += counts[ch]
        elif isinstance(payload, dict):
            for key, value in payload.items():
                ch = str(key).upper()
                if ch in freqs and isinstance(value, (int, float)):
                    freqs[ch] = float(value)

        self._frequencies = freqs
        self._counts = counts
        self._total_letters = total
        self.update()

    def clear_chart(self) -> None:
        """Reset all bars to 0%."""
        self._frequencies = {ch: 0.0 for ch in string.ascii_uppercase}
        self._counts = {ch: 0 for ch in string.ascii_uppercase}
        self._total_letters = 0
        self.update()

    def paintEvent(self, event: Any) -> None:
        """Draw gridlines, A-Z bars, percentages, and axis labels."""
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)

        rect = self.rect()
        bg_color = QColor("#0F172A")
        border_color = QColor("#334155")
        grid_color = QColor("#1E293B")
        bar_color = QColor("#38BDF8")
        peak_color = QColor("#22C55E")
        text_color = QColor("#F8FAFC")
        muted_color = QColor("#94A3B8")

        painter.fillRect(rect, bg_color)
        painter.setPen(QPen(border_color, 1))
        painter.drawRoundedRect(rect.adjusted(0, 0, -1, -1), 8, 8)

        left_pad = 40.0
        right_pad = 14.0
        top_pad = 26.0
        bottom_pad = 28.0
        plot_w = max(10.0, rect.width() - left_pad - right_pad)
        plot_h = max(10.0, rect.height() - top_pad - bottom_pad)

        max_pct = max(self._frequencies.values(), default=0.0)
        y_ceiling = max(15.0, ((int(max_pct) // 5) + 1) * 5.0) if max_pct > 0 else 20.0

        # Title / summary inside chart top
        title_font = QFont("Segoe UI", 9, QFont.Bold)
        painter.setFont(title_font)
        painter.setPen(muted_color)
        header_text = (
            f"Letter Frequency A-Z (Total letters: {self._total_letters})"
            if self._total_letters > 0
            else "Letter Frequency A-Z (Run Analyze Frequency)"
        )
        painter.drawText(
            QRectF(left_pad, 4, plot_w, 18),
            Qt.AlignLeft | Qt.AlignVCenter,
            header_text,
        )

        # Horizontal gridlines
        axis_font = QFont("Consolas", 8)
        painter.setFont(axis_font)
        steps = 4
        for idx in range(steps + 1):
            frac = idx / steps
            y = top_pad + plot_h * (1.0 - frac)
            painter.setPen(QPen(grid_color, 1))
            painter.drawLine(int(left_pad), int(y), int(left_pad + plot_w), int(y))
            val = y_ceiling * frac
            painter.setPen(muted_color)
            painter.drawText(
                QRectF(4, y - 8, left_pad - 8, 16),
                Qt.AlignRight | Qt.AlignVCenter,
                f"{val:.0f}%",
            )

        letters = list(string.ascii_uppercase)
        slot_w = plot_w / len(letters)
        bar_w = max(4.0, slot_w * 0.62)

        for idx, ch in enumerate(letters):
            pct = self._frequencies.get(ch, 0.0)
            bar_h = (pct / y_ceiling) * plot_h if y_ceiling > 0 else 0.0
            bar_h = min(plot_h, max(0.0, bar_h))
            x = left_pad + idx * slot_w + (slot_w - bar_w) / 2.0
            y = top_pad + plot_h - bar_h

            is_peak = max_pct > 0 and abs(pct - max_pct) < 1e-6
            fill = peak_color if is_peak else bar_color

            if bar_h > 0.5:
                painter.fillRect(QRectF(x, y, bar_w, bar_h), fill)

            if pct >= 1.0 and bar_w >= 10:
                painter.setPen(text_color)
                painter.drawText(
                    QRectF(x - 6, max(top_pad - 14, y - 14), bar_w + 12, 12),
                    Qt.AlignCenter,
                    f"{pct:.0f}",
                )

            painter.setPen(text_color if pct > 0 else muted_color)
            painter.drawText(
                QRectF(left_pad + idx * slot_w, top_pad + plot_h + 4, slot_w, 18),
                Qt.AlignCenter,
                ch,
            )

        painter.end()
