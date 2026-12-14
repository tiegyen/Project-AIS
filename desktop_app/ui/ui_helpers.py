"""Shared PyQt5 UI helpers for styling, tables, formatting, and alerts."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import QHeaderView, QLabel, QTableWidget, QTableWidgetItem, QWidget

DESIGNER_DIR: Path = Path(__file__).resolve().parent / "designer"


def set_dynamic_property(widget: QWidget, prop: str, value: Any) -> None:
    """Set a Qt dynamic property and force stylesheet repolish."""
    widget.setProperty(prop, value)
    style = widget.style()
    if style is not None:
        style.unpolish(widget)
        style.polish(widget)
    widget.update()


def show_alert_label(label: QLabel, message: str, level: str = "info") -> None:
    """Display a styled alert banner on a QLabel (danger, success, info)."""
    label.setText(message)
    set_dynamic_property(label, "alert", level)
    label.setVisible(True)


def clear_alert_label(label: QLabel) -> None:
    """Hide and clear an alert QLabel."""
    label.clear()
    label.setVisible(False)


def format_bytes(num_bytes: int | float | None) -> str:
    """Format byte counts into readable B/KB/MB/GB strings."""
    size = float(num_bytes or 0)
    if size <= 0:
        return "0 B"
    units = ("B", "KB", "MB", "GB")
    idx = 0
    while size >= 1024.0 and idx < len(units) - 1:
        size /= 1024.0
        idx += 1
    return f"{size:.0f} {units[idx]}" if idx == 0 or size >= 10 else f"{size:.1f} {units[idx]}"


def populate_table(
    table: QTableWidget,
    rows: list[list[Any]],
    *,
    stretch_last: bool = True,
    row_data: list[Any] | None = None,
) -> None:
    """Populate a QTableWidget cleanly from 2D row values."""
    table.setRowCount(len(rows))
    for r_idx, row in enumerate(rows):
        for c_idx, val in enumerate(row):
            item = QTableWidgetItem("" if val is None else str(val))
            item.setFlags(item.flags() & ~Qt.ItemIsEditable)
            if c_idx == 0 and row_data is not None and r_idx < len(row_data):
                item.setData(Qt.UserRole, row_data[r_idx])
            table.setItem(r_idx, c_idx, item)

    header = table.horizontalHeader()
    if header is not None:
        header.setStretchLastSection(stretch_last)
        header.setSectionResizeMode(QHeaderView.ResizeToContents)
        if stretch_last and table.columnCount() > 0:
            header.setSectionResizeMode(table.columnCount() - 1, QHeaderView.Stretch)
