"""Lab-only security testing utilities: Port Scanner, Scapy capture, login test (Cau 4).

Owner: Thanh vien 4 (Cau 4 - Port Scanner, Scapy, Lab Testing).
Safety rule: ONLY run against the team's own isolated lab host or localhost.
"""

from __future__ import annotations

from typing import Any


class ScannerLabService:
    """Service for controlled lab port scanning, packet inspection, and login rate tests."""

    def scan_tcp_ports(
        self, target_host: str, ports: list[int], timeout: float = 0.5
    ) -> list[dict[str, Any]]:
        """Scan specified TCP ports on an authorized lab host and report open services."""
        raise NotImplementedError("TODO: implement lab TCP port scanner")

    def capture_packet_summary(
        self, interface: str, bpf_filter: str, packet_count: int = 20
    ) -> list[dict[str, Any]]:
        """Capture packets with Scapy in lab to compare plaintext HTTP vs HTTPS/TLS."""
        raise NotImplementedError("TODO: implement Scapy packet capture summary")

    def run_low_rate_login_test(
        self,
        login_url: str,
        username: str,
        passwords: list[str],
        delay_seconds: float = 0.5,
    ) -> dict[str, Any]:
        """Run low-intensity login test against local lab server to verify lockout behavior."""
        raise NotImplementedError("TODO: implement low-rate login lockout test")
