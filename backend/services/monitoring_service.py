"""System monitoring (psutil), audit logging, and rate-limited Telegram alerts (Cau 4).

Owner: Thanh vien 3 (Cau 4 - psutil, Audit Log, Telegram, Rate Limit).
"""

from __future__ import annotations

from typing import Any


class MonitoringService:
    """Service for CPU/RAM/network metrics, audit logs, and rate-limited alerts."""

    def collect_system_metrics(self) -> dict[str, Any]:
        """Collect CPU percent, RAM usage, and open connection counts via psutil."""
        raise NotImplementedError("TODO: implement psutil metrics collection")

    def record_audit_log(
        self,
        user_id: int | None,
        action: str,
        ip_address: str,
        detail: str = "",
    ) -> None:
        """Write security audit event (LOGIN_FAIL, UPLOAD, DOWNLOAD, SHARE, REVOKE)."""
        raise NotImplementedError("TODO: implement audit log persistence")

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        """Retrieve recent audit log records for Web Admin monitoring dashboard."""
        raise NotImplementedError("TODO: implement audit log listing")

    def send_telegram_alert(
        self, message: str, category: str = "general"
    ) -> bool:
        """Send Telegram Bot alert while enforcing per-category rate limits."""
        raise NotImplementedError("TODO: implement rate-limited Telegram alert")

    def check_thresholds_and_alert(self) -> list[str]:
        """Evaluate CPU/RAM and auth failure thresholds and emit alerts if exceeded."""
        raise NotImplementedError("TODO: implement threshold evaluation")
