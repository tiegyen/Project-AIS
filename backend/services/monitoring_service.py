"""Real system monitoring (psutil), AuditLog DB/file persistence, Telegram alerts & Rate Limit (Cau 4).

Owner: Thanh vien 3 (Cau 4 - Tho: psutil, Audit Log, Telegram, Rate Limit).
"""

from __future__ import annotations

import csv
import io
import json
import os
import threading
import time
import urllib.error
import urllib.request
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

import psutil
from flask import has_app_context

from backend.config import Config
from backend.models.models import AuditLog, db, utcnow_naive

_ALERT_LOCK = threading.Lock()
_LAST_ALERT_AT: dict[str, float] = {}
_ALERT_HISTORY: list[dict[str, Any]] = []
_RATE_LIMIT_LOCK = threading.Lock()
_REQUEST_WINDOWS: dict[str, deque[float]] = defaultdict(deque)

_PLACEHOLDER_MARKERS = (
    "your_",
    "changeme",
    "placeholder",
    "replace_me",
    "example",
    "<",
    ">",
)


def _is_real_secret(value: str) -> bool:
    cleaned = value.strip()
    if not cleaned:
        return False
    lowered = cleaned.lower()
    return not any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


class MonitoringService:
    """Service providing real psutil metrics, DB/file audit logs, Telegram alerts, and rate limiting."""

    CPU_THRESHOLD = 85.0
    RAM_THRESHOLD = 85.0
    DISK_THRESHOLD = 90.0
    DEFAULT_COOLDOWN_SECONDS = 60

    @staticmethod
    def reset_alert_state() -> None:
        """Reset in-memory alert cooldowns, history, and rate-limit windows (useful for tests)."""
        with _ALERT_LOCK:
            _LAST_ALERT_AT.clear()
            _ALERT_HISTORY.clear()
        with _RATE_LIMIT_LOCK:
            _REQUEST_WINDOWS.clear()

    @staticmethod
    def _get_telegram_credentials() -> tuple[str, str]:
        token = str(
            os.getenv("TELEGRAM_BOT_TOKEN")
            or getattr(Config, "TELEGRAM_BOT_TOKEN", "")
            or os.getenv("TELEGRAM_TOKEN")
            or ""
        ).strip()
        chat_id = str(
            os.getenv("TELEGRAM_CHAT_ID")
            or getattr(Config, "TELEGRAM_CHAT_ID", "")
            or ""
        ).strip()
        return token, chat_id

    @classmethod
    def _is_telegram_configured(cls) -> bool:
        token, chat_id = cls._get_telegram_credentials()
        return _is_real_secret(token) and _is_real_secret(chat_id)

    @staticmethod
    def _mask_chat_id(chat_id: str) -> str:
        if len(chat_id) <= 4:
            return chat_id
        return "*" * (len(chat_id) - 4) + chat_id[-4:]

    @staticmethod
    def _count_network_connections() -> int:
        """Count active TCP/UDP connections safely without crashing when lacking admin rights."""
        try:
            return len(psutil.net_connections(kind="inet"))
        except (psutil.AccessDenied, PermissionError, OSError):
            try:
                return len(psutil.Process().net_connections(kind="inet"))
            except (psutil.AccessDenied, PermissionError, OSError):
                return 0

    @staticmethod
    def _append_audit_file(record: dict[str, Any]) -> None:
        """Mirror audit events to logs/audit.log as JSON Lines."""
        try:
            log_dir = Path(getattr(Config, "LOG_DIR", "logs"))
            log_dir.mkdir(parents=True, exist_ok=True)
            log_file = log_dir / "audit.log"
            with log_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            pass

    @staticmethod
    def _post_telegram_api(bot_token: str, chat_id: str, text: str, timeout: float = 5.0) -> tuple[bool, str]:
        """Send message via Telegram Bot API using stdlib urllib (no extra dependency issues)."""
        url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        payload = json.dumps({"chat_id": chat_id, "text": text}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status_code = getattr(resp, "status", 200)
                if 200 <= status_code < 300:
                    return True, "sent"
                return False, f"http_{status_code}"
        except urllib.error.HTTPError as exc:
            return False, f"http_{exc.code}"
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return False, f"network_error: {exc}"

    def collect_system_metrics(self) -> dict[str, Any]:
        """Collect real CPU, RAM, Disk, and network metrics via psutil."""
        cpu_percent = round(float(psutil.cpu_percent(interval=0.1)), 2)
        mem = psutil.virtual_memory()
        ram_percent = round(float(mem.percent), 2)
        ram_used_mb = round(mem.used / (1024 * 1024), 2)
        ram_total_mb = round(mem.total / (1024 * 1024), 2)

        root_path = os.path.abspath(os.sep)
        try:
            disk_percent = round(float(psutil.disk_usage(root_path).percent), 2)
        except OSError:
            disk_percent = 0.0

        try:
            net_io = psutil.net_io_counters()
            net_sent_mb = round(net_io.bytes_sent / (1024 * 1024), 2)
            net_recv_mb = round(net_io.bytes_recv / (1024 * 1024), 2)
        except OSError:
            net_sent_mb = 0.0
            net_recv_mb = 0.0

        connections = self._count_network_connections()

        return {
            "cpu_percent": cpu_percent,
            "ram_percent": ram_percent,
            "ram_used_mb": ram_used_mb,
            "ram_total_mb": ram_total_mb,
            "disk_percent": disk_percent,
            "net_sent_mb": net_sent_mb,
            "net_recv_mb": net_recv_mb,
            "connections_count": connections,
            "active_connections": connections,
            "timestamp": utcnow_naive().isoformat() + "Z",
            "is_mock": False,
        }

    def check_rate_limit(
        self,
        client_key: str,
        max_requests: int = 10,
        window_seconds: int = 60,
    ) -> bool:
        """Sliding-window rate limiter returning True if allowed, False if blocked."""
        now_mono = time.monotonic()
        with _RATE_LIMIT_LOCK:
            window = _REQUEST_WINDOWS[client_key]
            while window and (now_mono - window[0]) >= window_seconds:
                window.popleft()
            if len(window) >= max_requests:
                return False
            window.append(now_mono)
            return True

    def record_audit_log(
        self,
        user_id: int | None,
        action: str,
        ip_address: str = "",
        detail: str = "",
        level: str = "INFO",
        username: str | None = None,
    ) -> AuditLog:
        """Persist security audit event to AuditLog table and mirror to logs/audit.log."""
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
            level=level.strip().upper(),
            ip_address=ip_address,
            details=detail,
        )
        db.session.add(entry)
        db.session.commit()
        self._append_audit_file(entry.to_dict())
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
        """Send alert to Telegram with per-category cooldown rate limiting."""
        now_mono = time.monotonic()
        timestamp = utcnow_naive().isoformat() + "Z"

        with _ALERT_LOCK:
            last_sent = _LAST_ALERT_AT.get(category)
            if last_sent is not None and (now_mono - last_sent) < cooldown_seconds:
                _ALERT_HISTORY.insert(
                    0,
                    {
                        "category": category,
                        "message": message,
                        "level": "WARNING",
                        "status": "rate_limited",
                        "rate_limited": True,
                        "telegram_sent": False,
                        "delivered": False,
                        "is_mock": False,
                        "timestamp": timestamp,
                    },
                )
                del _ALERT_HISTORY[100:]
                return False
            _LAST_ALERT_AT[category] = now_mono

        token, chat_id = self._get_telegram_credentials()
        configured = _is_real_secret(token) and _is_real_secret(chat_id)
        formatted = f"[Project-AIS ALERT | {category.upper()}]\n{timestamp}\n{message}"

        telegram_sent = False
        delivered = False
        status = "logged_no_telegram"
        detail = "Telegram credentials not configured; alert logged locally."

        if configured:
            ok, info = self._post_telegram_api(token, chat_id, formatted)
            telegram_sent = ok
            delivered = ok
            status = "sent" if ok else "failed"
            detail = "Delivered to Telegram" if ok else f"Telegram error: {info}"

        record = {
            "category": category,
            "message": message,
            "level": "WARNING",
            "status": status,
            "detail": detail,
            "rate_limited": False,
            "telegram_sent": telegram_sent,
            "delivered": delivered,
            "is_mock": False,
            "timestamp": timestamp,
        }
        with _ALERT_LOCK:
            _ALERT_HISTORY.insert(0, record)
            del _ALERT_HISTORY[100:]

        self._append_audit_file(
            {
                "timestamp": timestamp,
                "action": f"ALERT_{category.upper()}",
                "level": "WARNING",
                "details": f"{message} ({status})",
            }
        )
        return True if (not configured or delivered) else False

    def check_thresholds_and_alert(self) -> list[str]:
        """Evaluate CPU, RAM, and Disk thresholds and trigger alerts when exceeded."""
        metrics = self.collect_system_metrics()
        triggered: list[str] = []

        checks = [
            (
                "cpu_high",
                metrics["cpu_percent"],
                self.CPU_THRESHOLD,
                f"CPU usage high: {metrics['cpu_percent']}% (threshold {self.CPU_THRESHOLD}%)",
            ),
            (
                "ram_high",
                metrics["ram_percent"],
                self.RAM_THRESHOLD,
                f"RAM usage high: {metrics['ram_percent']}% "
                f"({metrics['ram_used_mb']}/{metrics['ram_total_mb']} MB, threshold {self.RAM_THRESHOLD}%)",
            ),
            (
                "disk_high",
                metrics.get("disk_percent", 0.0),
                self.DISK_THRESHOLD,
                f"Disk usage high: {metrics.get('disk_percent', 0.0)}% (threshold {self.DISK_THRESHOLD}%)",
            ),
        ]

        for category, value, threshold, msg in checks:
            if value >= threshold:
                triggered.append(msg)
                self.send_telegram_alert(msg, category=category)
                if has_app_context():
                    try:
                        self.record_audit_log(
                            user_id=None,
                            action=f"RESOURCE_{category.upper()}",
                            ip_address="127.0.0.1",
                            detail=msg,
                            level="WARNING",
                            username="system",
                        )
                    except Exception:
                        db.session.rollback()

        return triggered

    def get_alert_status(self) -> dict[str, Any]:
        """Return real monitoring configuration, Telegram status, rate-limit info, and alert history."""
        token, chat_id = self._get_telegram_credentials()
        configured = _is_real_secret(token) and _is_real_secret(chat_id)
        with _ALERT_LOCK:
            history = list(_ALERT_HISTORY)
            active_categories = sorted(_LAST_ALERT_AT.keys())

        return {
            "config": {
                "telegram_configured": configured,
                "cooldown_seconds": self.DEFAULT_COOLDOWN_SECONDS,
                "cpu_threshold": self.CPU_THRESHOLD,
                "ram_threshold": self.RAM_THRESHOLD,
                "disk_threshold": self.DISK_THRESHOLD,
                "is_mock": False,
            },
            "telegram": {
                "configured": configured,
                "chat_id": self._mask_chat_id(chat_id) if configured else "",
                "detail": (
                    "Telegram Bot API ready"
                    if configured
                    else "Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in .env to enable live delivery"
                ),
            },
            "rate_limit": {
                "cooldown_seconds": self.DEFAULT_COOLDOWN_SECONDS,
                "active_categories": active_categories,
                "rule": f"Toi da 1 canh bao / danh muc moi {self.DEFAULT_COOLDOWN_SECONDS}s",
            },
            "alerts": history,
            "is_mock": False,
        }