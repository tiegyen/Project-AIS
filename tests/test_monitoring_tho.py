"""Unit & integration tests for Cau 4 MonitoringService: psutil, AuditLog, Telegram, Rate Limit (Tho)."""

from __future__ import annotations

from backend.services.monitoring_service import MonitoringService


def test_collect_system_metrics_uses_real_psutil() -> None:
    service = MonitoringService()
    metrics = service.collect_system_metrics()

    assert metrics["is_mock"] is False
    assert 0.0 <= metrics["cpu_percent"] <= 100.0
    assert 0.0 <= metrics["ram_percent"] <= 100.0
    assert metrics["ram_total_mb"] > 0.0
    assert metrics["ram_used_mb"] >= 0.0
    assert 0.0 <= metrics["disk_percent"] <= 100.0
    assert metrics["connections_count"] >= 0
    assert metrics["active_connections"] == metrics["connections_count"]
    assert metrics["timestamp"].endswith("Z")


def test_telegram_alert_cooldown_rate_limit_and_delivery(monkeypatch) -> None:
    MonitoringService.reset_alert_state()
    service = MonitoringService()

    sent_payloads: list[tuple[str, str, str]] = []

    def _fake_post(bot_token: str, chat_id: str, text: str, timeout: float = 5.0):
        sent_payloads.append((bot_token, chat_id, text))
        return True, "sent"

    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "123456:REAL_TEST_TOKEN")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "987654321")
    monkeypatch.setattr(MonitoringService, "_post_telegram_api", staticmethod(_fake_post))

    # Lần 1 trong danh mục cpu_high -> gửi thành công
    assert service.send_telegram_alert("CPU 92%", category="cpu_high", cooldown_seconds=60) is True
    # Lần 2 ngay lập tức cùng danh mục -> bị chặn bởi rate limit
    assert service.send_telegram_alert("CPU 95%", category="cpu_high", cooldown_seconds=60) is False
    # Danh mục khác (ram_high) -> vẫn gửi bình thường
    assert service.send_telegram_alert("RAM 91%", category="ram_high", cooldown_seconds=60) is True

    assert len(sent_payloads) == 2
    status = service.get_alert_status()
    assert status["is_mock"] is False
    assert status["telegram"]["configured"] is True
    assert status["alerts"][1]["rate_limited"] is True
    assert status["alerts"][0]["telegram_sent"] is True


def test_check_thresholds_and_alert_triggers_and_clears(monkeypatch) -> None:
    MonitoringService.reset_alert_state()
    service = MonitoringService()
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)

    # Giả lập CPU & RAM vượt ngưỡng -> phải sinh 2 cảnh báo
    monkeypatch.setattr(
        service,
        "collect_system_metrics",
        lambda: {
            "cpu_percent": 94.5,
            "ram_percent": 91.0,
            "ram_used_mb": 7450.0,
            "ram_total_mb": 8192.0,
            "disk_percent": 50.0,
            "connections_count": 5,
            "active_connections": 5,
            "timestamp": "2026-12-25T00:00:00Z",
            "is_mock": False,
        },
    )
    alerts = service.check_thresholds_and_alert()
    assert len(alerts) == 2
    assert any("CPU" in msg for msg in alerts)
    assert any("RAM" in msg for msg in alerts)

    # Giả lập tải bình thường -> không sinh cảnh báo
    monkeypatch.setattr(
        service,
        "collect_system_metrics",
        lambda: {
            "cpu_percent": 15.0,
            "ram_percent": 40.0,
            "ram_used_mb": 3200.0,
            "ram_total_mb": 8192.0,
            "disk_percent": 45.0,
            "connections_count": 3,
            "active_connections": 3,
            "timestamp": "2026-12-25T00:00:01Z",
            "is_mock": False,
        },
    )
    assert service.check_thresholds_and_alert() == []


def test_sliding_window_rate_limit() -> None:
    MonitoringService.reset_alert_state()
    service = MonitoringService()

    assert service.check_rate_limit("192.168.1.10", max_requests=3, window_seconds=30) is True
    assert service.check_rate_limit("192.168.1.10", max_requests=3, window_seconds=30) is True
    assert service.check_rate_limit("192.168.1.10", max_requests=3, window_seconds=30) is True
    assert service.check_rate_limit("192.168.1.10", max_requests=3, window_seconds=30) is False
    assert service.check_rate_limit("192.168.1.11", max_requests=3, window_seconds=30) is True


def test_audit_log_persistence_and_csv_export(client) -> None:
    service = MonitoringService()
    with client.application.app_context():
        entry = service.record_audit_log(
            user_id=None,
            action="THO_TEST_ACTION",
            ip_address="127.0.0.1",
            detail="Kiem thu ghi audit log Cau 4",
            level="WARNING",
            username="tho",
        )
        assert entry.id is not None

        logs = service.list_audit_logs(limit=10, action="THO_TEST_ACTION", level="WARNING")
        assert len(logs) >= 1
        assert logs[0]["username"] == "tho"

        csv_text = service.export_audit_logs_csv(action="THO_TEST_ACTION", level="WARNING")
        assert "THO_TEST_ACTION" in csv_text
        assert "Kiem thu ghi audit log Cau 4" in csv_text