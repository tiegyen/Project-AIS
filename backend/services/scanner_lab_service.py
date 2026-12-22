"""Lab-only security testing service: TCP Port Scanner, Scapy capture, login test.

Owner: Thanh vien 4 (Cau 4 - Port Scanner, Scapy, Lab Testing).
Status: REAL IMPLEMENTATION - restricted to localhost/private lab networks.
"""

from __future__ import annotations
import ipaddress
import socket
import errno
from typing import Any

from scapy.all import sniff
from scapy.error import Scapy_Exception
import time
import requests
from urllib.parse import urlparse


class ScannerLabService:
    """Provide lab-only TCP scanning, packet capture, and login lockout testing."""

    def scan_tcp_ports(
        self, target_host: str, ports: list[int], timeout: float = 0.3
    ) -> list[dict[str, Any]]:
        """Scan TCP ports on localhost or a private lab network."""

        if not isinstance(target_host, str) or not target_host.strip():
            raise ValueError("target_host must be a non-empty string.")

        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise TypeError("timeout must be a number.")

        if not 0 < timeout <= 5:
            raise ValueError("timeout must be between 0 and 5 seconds.")

        if not isinstance(ports, list):
            raise TypeError("ports must be a list.")

        if len(ports) > 256:
            raise ValueError("A maximum of 256 ports is allowed per scan.")

        for port in ports:
            if isinstance(port, bool) or not isinstance(port, int):
                raise TypeError("Each port must be an integer.")
            if not 1 <= port <= 65535:
                raise ValueError(f"Invalid TCP port: {port}")

        try:
            resolved = socket.getaddrinfo(
                target_host.strip(), None, type=socket.SOCK_STREAM
            )
        except socket.gaierror as exc:
            raise ValueError(f"Cannot resolve target host: {target_host}") from exc

        target_ips = list({item[4][0].split("%")[0] for item in resolved})

        if not target_ips:
            raise ValueError("No IP addresses found for target host.")

        for address in target_ips:
            ip = ipaddress.ip_address(address)

            allowed = ip.is_loopback or ip.is_private or ip.is_link_local

            if not allowed or ip.is_multicast or ip.is_unspecified:
                raise ValueError(
                    "Only localhost or private lab network targets are allowed."
                )

        results = []

        for port in ports:
            status = "closed"
            service = "unknown"
            saw_filtered = False
            saw_refused = False

            for address in target_ips:
                family = socket.AF_INET6 if ":" in address else socket.AF_INET

                try:
                    with socket.socket(family, socket.SOCK_STREAM) as sock:
                        sock.settimeout(timeout)
                        sock.connect((address, port))

                        status = "open"

                        try:
                            service = socket.getservbyport(port, "tcp")
                        except OSError:
                            service = "unknown"

                        break

                except (socket.timeout, TimeoutError):
                    saw_filtered = True

                except ConnectionRefusedError:
                    saw_refused = True

                except OSError as exc:
                    if (
                        exc.errno == errno.ECONNREFUSED
                        or getattr(exc, "winerror", None) == 10061
                    ):
                        saw_refused = True
                    else:
                        saw_filtered = True

            if status != "open":
                if saw_filtered:
                    status = "filtered"
                elif saw_refused:
                    status = "closed"

            results.append(
                {
                    "host": target_host,
                    "port": port,
                    "status": status,
                    "service": service,
                    "is_mock": False,
                }
            )

        return results

    def capture_packet_summary(
        self, interface: str, bpf_filter: str, packet_count: int = 20
    ) -> list[dict[str, Any]]:
        """Capture and summarize packets on a lab network interface."""

        if not isinstance(interface, str) or not interface.strip():
            raise ValueError("interface must be a non-empty string.")

        if not isinstance(bpf_filter, str):
            raise TypeError("bpf_filter must be a string.")

        if isinstance(packet_count, bool) or not isinstance(packet_count, int):
            raise TypeError("packet_count must be an integer.")

        if not 1 <= packet_count <= 200:
            raise ValueError("packet_count must be between 1 and 200.")

        try:
            packets = sniff(
                iface=interface.strip(),
                filter=bpf_filter.strip() or None,
                count=packet_count,
                timeout=5,
                store=True,
            )

            if packets:
                packet_lines = [
                    f"{index}. {packet.summary()}"
                    for index, packet in enumerate(packets, start=1)
                ]
                summary = f"Captured {len(packets)} packet(s):\n" + "\n".join(
                    packet_lines
                )
            else:
                summary = "No packets captured within the 5-second timeout."

        except (OSError, Scapy_Exception) as exc:
            summary = f"Capture failed: {type(exc).__name__}: {exc}"

        return [
            {
                "interface": interface,
                "filter": bpf_filter,
                "requested_count": packet_count,
                "summary": summary,
                "is_mock": False,
            }
        ]

    def run_low_rate_login_test(
        self,
        login_url: str,
        username: str,
        passwords: list[str],
        delay_seconds: float = 0.5,
    ) -> dict[str, Any]:
        """Perform a low-rate login lockout test against an authorized lab server."""

        if not isinstance(login_url, str) or not login_url.strip():
            raise ValueError("login_url must be a non-empty string.")

        if not isinstance(username, str) or not username.strip():
            raise ValueError("username must be a non-empty string.")

        if not isinstance(passwords, list):
            raise TypeError("passwords must be a list.")

        if len(passwords) > 10:
            raise ValueError("A maximum of 10 passwords is allowed per test.")

        for password in passwords:
            if not isinstance(password, str) or not password:
                raise ValueError("Each password must be a non-empty string.")

        if isinstance(delay_seconds, bool) or not isinstance(
            delay_seconds, (int, float)
        ):
            raise TypeError("delay_seconds must be a number.")

        if not 0.5 <= delay_seconds <= 5:
            raise ValueError("delay_seconds must be between 0.5 and 5 seconds.")

        parsed = urlparse(login_url.strip())

        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.path.rstrip("/") != "/api/auth/login"
            or parsed.fragment
        ):
            raise ValueError(
                "login_url must point to the lab /api/auth/login endpoint."
            )

        try:
            resolved = socket.getaddrinfo(
                parsed.hostname,
                parsed.port or (443 if parsed.scheme == "https" else 80),
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror as exc:
            raise ValueError("Cannot resolve login server hostname.") from exc

        target_ips = {item[4][0].split("%")[0] for item in resolved}

        if not target_ips:
            raise ValueError("No IP addresses found for login server.")

        for address in target_ips:
            ip = ipaddress.ip_address(address)

            if not (ip.is_loopback or ip.is_private or ip.is_link_local):
                raise ValueError(
                    "Login testing is restricted to localhost or private lab networks."
                )

        attempts_completed = 0
        lockout_detected = False
        login_succeeded = False
        status = "no_passwords_provided"

        session = requests.Session()
        session.trust_env = False

        for index, password in enumerate(passwords):
            if index > 0:
                time.sleep(delay_seconds)

            try:
                response = session.post(
                    login_url.strip(),
                    json={
                        "username": username.strip(),
                        "password": password,
                    },
                    timeout=5,
                    allow_redirects=False,
                )
            except requests.RequestException as exc:
                status = f"request_error: {type(exc).__name__}"
                break

            attempts_completed += 1
            status_code = response.status_code

            if status_code == 423:
                lockout_detected = True
                status = "account_locked"
                break

            if status_code == 200:
                login_succeeded = True
                status = "login_succeeded"
                break

            if status_code == 401:
                status = "invalid_credentials"
                continue

            status = f"unexpected_http_{status_code}"
            break

        if passwords and attempts_completed == len(passwords):
            if not lockout_detected and not login_succeeded:
                status = "completed_no_lockout"

        return {
            "login_url": login_url,
            "username": username,
            "attempts_planned": len(passwords),
            "delay_seconds": delay_seconds,
            "status": status,
            "is_mock": False,
            "attempts_completed": attempts_completed,
            "lockout_detected": lockout_detected,
            "login_succeeded": login_succeeded,
        }
