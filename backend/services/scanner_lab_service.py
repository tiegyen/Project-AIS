"""Mock lab-only security testing stub: Port Scanner, Scapy capture, login test (Cau 4).

Owner: Thanh vien 4 (Cau 4 - Port Scanner, Scapy, Lab Testing).
Status: MOCK / STUB. Teammate must implement real socket port scan & Scapy lab capture.
"""

from __future__ import annotations

from typing import Any


class ScannerLabService:
    """Mock lab testing service returning sample schema without real network scans."""

    def scan_tcp_ports(
        self, target_host: str, ports: list[int], timeout: float = 0.3
    ) -> list[dict[str, Any]]:
        """Return mock TCP port scan results without opening real sockets."""
        # TODO: [Cau 4 - Thanh vien 4] tu cai dat thuat toan that tai day
        _ = timeout
        return [
            {
                "host": target_host,
                "port": int(port),
                "status": "open" if int(port) in {5000, 8765} else "closed",
                "service": "[MOCK] Flask" if int(port) == 5000 else "[MOCK] WS",
                "is_mock": True,
            }
            for port in ports
        ]

    def capture_packet_summary(
        self, interface: str, bpf_filter: str, packet_count: int = 20
    ) -> list[dict[str, Any]]:
        """Return mock Scapy packet capture summary."""
        # TODO: [Cau 4 - Thanh vien 4] tu cai dat thuat toan that tai day
        return [
            {
                "interface": interface,
                "filter": bpf_filter,
                "requested_count": packet_count,
                "summary": "[MOCK] Sample HTTP vs TLS packet capture summary",
                "is_mock": True,
            }
        ]

    def run_low_rate_login_test(
        self,
        login_url: str,
        username: str,
        passwords: list[str],
        delay_seconds: float = 0.5,
    ) -> dict[str, Any]:
        """Return mock low-rate brute-force lockout measurement result."""
        # TODO: [Cau 4 - Thanh vien 4] tu cai dat thuat toan that tai day
        return {
            "login_url": login_url,
            "username": username,
            "attempts_planned": len(passwords),
            "delay_seconds": delay_seconds,
            "status": "[MOCK] stub_ready",
            "is_mock": True,
        }
