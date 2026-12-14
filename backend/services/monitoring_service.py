"""Mock system monitoring, real AuditLog DB queries, and mock Telegram alerts (Cau 4).

Owner: Thanh vien 3 (Cau 4 - psutil, Audit Log, Telegram, Rate Limit).
Status: MOCK / STUB for psutil & Telegram; AuditLog DB persistence/CSV kept for Admin UI.
"""

from __future__ import annotations

import csv
import io
import threading
import time
from typing import Any

from backend.models.models import AuditLog, db, utcnow_naive

_ALERT_LOCK = threading.Lock()
_LAST_ALERT_AT: dict[str, float] = {}
_ALERT_HISTORY: list[dict[str, Any]] = [
    {
        "category": "mock_init",
        "message": "[MOCK] Sample monitoring alert ready (replace with real psutil/Telegram).",
        "level": "INFO",
        "status": "mock",
        "rate_limited": False,
        "telegram_sent": False,
        "delivered": False,
        "is_mock": True,
        "timestamp": "2026-12-15T00:00:00Z",
    }
]


class MonitoringService:
    """Service providing mock CPU/RAM metrics, DB audit log queries, and mock alerts."""

    CPU_THRESHOLD = 85.0
    RAM_THRESHOLD = 85.0
    DEFAULT_COOLDOWN_SECONDS = 60

    def collect_system_metrics(self) -> dict[str, Any]:
        """Return static mock CPU, RAM, and network connection counts."""
        # TODO: [Cau 4 - Thanh vien 3] tu cai dat thuat toan that tai day
        return {
            "cpu_percent": 24.5,
            "ram_percent": 48.2,
            "ram_used_mb": 3948.0,
            "ram_total_mb": 8192.0,
            "connections_count": 7,
            "active_connections": 7,
            "timestamp": utcnow_naive().isoformat() + "Z",
            "is_mock": True,
        }

    def record_audit_log(
        self,
        user_id: int | None,
        action: str,
        ip_address: str = "",
        detail: str = "",
        level: str = "INFO",
        username: str | None = None,
    ) -> AuditLog:
        """Persist security audit event to AuditLog table (used by Tai's Auth & File routes)."""
        resolved_username = username or "anonymous"
        if user_id is not None and not username:
            from backend.models.models import User

            user = db.session.get(User, user_id)
            if user is not None:
                resolved_username = user.username

        entry = AuditLog(
            user_id=user_id,
            username=resolved_username,
            action=action,
            level=level,
            ip_address=ip_address,
            details=detail,
        )
        db.session.add(entry)
        db.session.commit()
        return entry

    def list_audit_logs(
        self,
        limit: int = 100,
        action: str | None = None,
        level: str | None = None,
        username: str | None = None,
    ) -> list[dict[str, Any]]:
        """Query filtered recent audit logs from SQLite DB for Web Admin UI."""
        query = AuditLog.query
        if action:
            query = query.filter(AuditLog.action.ilike(f"%{action.strip()}%"))
        if level:
            query = query.filter(AuditLog.level == level.strip().upper())
        if username:
            query = query.filter(AuditLog.username.ilike(f"%{username.strip()}%"))
        rows = (
            query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .limit(max(1, min(int(limit), 1000)))
            .all()
        )
        return [row.to_dict() for row in rows]

    def export_audit_logs_csv(
        self,
        action: str | None = None,
        level: str | None = None,
        username: str | None = None,
        limit: int = 500,
    ) -> str:
        """Export filtered AuditLog rows to CSV string."""
        rows = self.list_audit_logs(
            limit=limit, action=action, level=level, username=username
        )
        buf = io.StringIO()
        writer = csv.DictWriter(
            buf,
            fieldnames=[
                "id",
                "created_at",
                "user_id",
                "username",
                "action",
                "level",
                "ip_address",
                "details",
            ],
        )
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
        return buf.getvalue()

    def send_telegram_alert(
        self,
        message: str,
        category: str = "general",
        cooldown_seconds: int = DEFAULT_COOLDOWN_SECONDS,
    ) -> bool:
        """Mock Telegram alert sender with in-memory per-category rate limit check."""
        # TODO: [Cau 4 - Thanh vien 3] tu cai dat thuat toan that tai day
        now_mono = time.monotonic()
        with _ALERT_LOCK:
            last_sent = _LAST_ALERT_AT.get(category)
            if last_sent is not None and (now_mono - last_sent) < cooldown_seconds:
                _ALERT_HISTORY.insert(
                    0,
                    {
                        "category": category,
                        "message": f"[MOCK] {message}",
                        "level": "WARNING",
                        "status": "rate_limited",
                        "rate_limited": True,
                        "telegram_sent": False,
                        "delivered": False,
                        "is_mock": True,
                        "timestamp": utcnow_naive().isoformat() + "Z",
                    },
                )
                del _ALERT_HISTORY[100:]
                return False
            _LAST_ALERT_AT[category] = now_mono
            _ALERT_HISTORY.insert(
                0,
                {
                    "category": category,
                    "message": f"[MOCK] {message}",
                    "level": "WARNING",
                    "status": "mock_logged",
                    "rate_limited": False,
                    "telegram_sent": False,
                    "delivered": False,
                    "is_mock": True,
                    "timestamp": utcnow_naive().isoformat() + "Z",
                },
            )
            del _ALERT_HISTORY[100:]
        return True

    def check_thresholds_and_alert(self) -> list[str]:
        """Mock threshold evaluator returning empty list under normal mock load."""
        # TODO: [Cau 4 - Thanh vien 3] tu cai dat thuat toan that tai day
        _ = self.collect_system_metrics()
        return []

    def get_alert_status(self) -> dict[str, Any]:
        """Return mock alert configuration and history for Web Admin dashboard."""
        # TODO: [Cau 4 - Thanh vien 3] tu cai dat thuat toan that tai day
        with _ALERT_LOCK:
            history = list(_ALERT_HISTORY)
        return {
            "config": {
                "telegram_configured": False,
                "cooldown_seconds": self.DEFAULT_COOLDOWN_SECONDS,
                "cpu_threshold": self.CPU_THRESHOLD,
                "ram_threshold": self.RAM_THRESHOLD,
                "is_mock": True,
            },
            "telegram": {
                "configured": False,
                "chat_id": "",
                "detail": "[MOCK] Telegram alert sender not wired yet",
            },
            "rate_limit": {
                "cooldown_seconds": self.DEFAULT_COOLDOWN_SECONDS,
                "rule": f"[MOCK] Toi da 1 canh bao / danh muc moi {self.DEFAULT_COOLDOWN_SECONDS}s",
            },
            "alerts": history,
            "is_mock": True,
        }
