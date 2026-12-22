from unittest.mock import MagicMock, patch

import pytest

from backend.services.scanner_lab_service import ScannerLabService
from unittest.mock import MagicMock, patch


@pytest.fixture
def scanner():
    return ScannerLabService()


@patch("backend.services.scanner_lab_service.socket.socket")
def test_scan_tcp_port_open(mock_socket, scanner):
    mock_sock = MagicMock()
    mock_socket.return_value.__enter__.return_value = mock_sock
    mock_sock.connect.return_value = None

    with patch(
        "backend.services.scanner_lab_service.socket.getservbyport",
        return_value="http",
    ):
        result = scanner.scan_tcp_ports("127.0.0.1", [80])

    assert result == [
        {
            "host": "127.0.0.1",
            "port": 80,
            "status": "open",
            "service": "http",
            "is_mock": False,
        }
    ]


@patch("backend.services.scanner_lab_service.socket.socket")
def test_scan_tcp_port_closed(mock_socket, scanner):
    mock_sock = MagicMock()
    mock_socket.return_value.__enter__.return_value = mock_sock
    mock_sock.connect.side_effect = ConnectionRefusedError()

    result = scanner.scan_tcp_ports("127.0.0.1", [9999])

    assert result[0]["status"] == "closed"
    assert result[0]["is_mock"] is False


@patch("backend.services.scanner_lab_service.socket.socket")
def test_scan_tcp_port_filtered(mock_socket, scanner):
    mock_sock = MagicMock()
    mock_socket.return_value.__enter__.return_value = mock_sock
    mock_sock.connect.side_effect = TimeoutError("timed out")

    result = scanner.scan_tcp_ports("127.0.0.1", [9999])

    assert result[0]["status"] == "filtered"
    assert result[0]["is_mock"] is False


def test_scan_rejects_empty_host(scanner):
    with pytest.raises(ValueError):
        scanner.scan_tcp_ports("", [80])


def test_scan_rejects_invalid_port(scanner):
    with pytest.raises(ValueError):
        scanner.scan_tcp_ports("127.0.0.1", [70000])


def test_scan_rejects_non_integer_port(scanner):
    with pytest.raises(TypeError):
        scanner.scan_tcp_ports("127.0.0.1", ["80"])


def test_scan_rejects_invalid_timeout(scanner):
    with pytest.raises(ValueError):
        scanner.scan_tcp_ports("127.0.0.1", [80], timeout=0)


def test_scan_rejects_public_target(scanner):
    with pytest.raises(ValueError):
        scanner.scan_tcp_ports("8.8.8.8", [80])


def test_scan_accepts_empty_ports(scanner):
    result = scanner.scan_tcp_ports("127.0.0.1", [])

    assert result == []


def test_scan_rejects_more_than_256_ports(scanner):
    ports = list(range(1, 258))

    with pytest.raises(ValueError):
        scanner.scan_tcp_ports("127.0.0.1", ports)


def test_scan_rejects_boolean_timeout(scanner):
    with pytest.raises(TypeError):
        scanner.scan_tcp_ports("127.0.0.1", [80], timeout=True)


def test_scan_rejects_string_timeout(scanner):
    with pytest.raises(TypeError):
        scanner.scan_tcp_ports("127.0.0.1", [80], timeout="0.3")


def test_scan_rejects_boolean_port(scanner):
    with pytest.raises(TypeError):
        scanner.scan_tcp_ports("127.0.0.1", [True])


@patch("backend.services.scanner_lab_service.sniff")
def test_capture_packet_summary_success(mock_sniff, scanner):
    packet = MagicMock()
    packet.summary.return_value = "IP / TCP 127.0.0.1:5000 > 127.0.0.1:5001"
    mock_sniff.return_value = [packet]

    result = scanner.capture_packet_summary(
        r"\Device\NPF_Loopback",
        "tcp port 5000",
        5,
    )

    assert len(result) == 1
    assert result[0]["interface"] == r"\Device\NPF_Loopback"
    assert result[0]["filter"] == "tcp port 5000"
    assert result[0]["requested_count"] == 5
    assert "Captured 1 packet(s)" in result[0]["summary"]
    assert "127.0.0.1:5000" in result[0]["summary"]
    assert result[0]["is_mock"] is False

    mock_sniff.assert_called_once_with(
        iface=r"\Device\NPF_Loopback",
        filter="tcp port 5000",
        count=5,
        timeout=5,
        store=True,
    )


@patch("backend.services.scanner_lab_service.sniff")
def test_capture_packet_summary_no_packets(mock_sniff, scanner):
    mock_sniff.return_value = []

    result = scanner.capture_packet_summary(
        r"\Device\NPF_Loopback",
        "tcp port 5000",
        5,
    )

    assert "No packets captured" in result[0]["summary"]
    assert result[0]["is_mock"] is False


@patch("backend.services.scanner_lab_service.sniff")
def test_capture_packet_summary_capture_error(mock_sniff, scanner):
    mock_sniff.side_effect = OSError("Npcap permission denied")

    result = scanner.capture_packet_summary(
        r"\Device\NPF_Loopback",
        "tcp",
        5,
    )

    assert "Capture failed" in result[0]["summary"]
    assert "Npcap permission denied" in result[0]["summary"]
    assert result[0]["is_mock"] is False


def test_capture_rejects_empty_interface(scanner):
    with pytest.raises(ValueError):
        scanner.capture_packet_summary("", "tcp", 5)


def test_capture_rejects_invalid_packet_count_type(scanner):
    with pytest.raises(TypeError):
        scanner.capture_packet_summary(
            r"\Device\NPF_Loopback",
            "tcp",
            True,
        )


def test_capture_rejects_invalid_packet_count_value(scanner):
    with pytest.raises(ValueError):
        scanner.capture_packet_summary(
            r"\Device\NPF_Loopback",
            "tcp",
            0,
        )


# @patch("backend.services.scanner_lab_service.requests.Session.post")
@patch("backend.services.scanner_lab_service.requests.Session.post")
def test_login_test_detects_invalid_credentials(mock_post, scanner):
    mock_post.return_value.status_code = 401

    with patch("backend.services.scanner_lab_service.time.sleep"):
        result = scanner.run_low_rate_login_test(
            "http://127.0.0.1:5000/api/auth/login",
            "lab_user",
            ["wrong-one", "wrong-two"],
        )

    assert result["attempts_completed"] == 2
    assert result["status"] == "completed_no_lockout"
    assert result["lockout_detected"] is False
    assert result["is_mock"] is False


@patch("backend.services.scanner_lab_service.requests.Session.post")
def test_login_test_detects_account_lockout(mock_post, scanner):
    mock_post.return_value.status_code = 423

    result = scanner.run_low_rate_login_test(
        "http://127.0.0.1:5000/api/auth/login",
        "lab_user",
        ["wrong-password"],
    )

    assert result["attempts_completed"] == 1
    assert result["status"] == "account_locked"
    assert result["lockout_detected"] is True


@patch("backend.services.scanner_lab_service.requests.Session.post")
def test_login_test_stops_after_success(mock_post, scanner):
    mock_post.return_value.status_code = 200

    result = scanner.run_low_rate_login_test(
        "http://127.0.0.1:5000/api/auth/login",
        "lab_user",
        ["candidate-one", "candidate-two"],
    )

    assert result["attempts_completed"] == 1
    assert result["login_succeeded"] is True
    assert result["status"] == "login_succeeded"


def test_login_test_rejects_too_many_passwords(scanner):
    with pytest.raises(ValueError):
        scanner.run_low_rate_login_test(
            "http://127.0.0.1:5000/api/auth/login",
            "lab_user",
            ["wrong"] * 11,
        )


def test_login_test_rejects_invalid_delay(scanner):
    with pytest.raises(ValueError):
        scanner.run_low_rate_login_test(
            "http://127.0.0.1:5000/api/auth/login",
            "lab_user",
            ["wrong"],
            delay_seconds=0.1,
        )


def test_login_test_rejects_public_target(scanner):
    with pytest.raises(ValueError):
        scanner.run_low_rate_login_test(
            "https://example.com/api/auth/login",
            "lab_user",
            ["wrong"],
        )


# python -m pytest tests/test_scanner_lab_service.py -v
