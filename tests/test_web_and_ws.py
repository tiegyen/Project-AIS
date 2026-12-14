"""Integration tests for Flask Web UI routes and 3-client concurrent WebSocket transfers."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

from backend.sockets.file_transfer_ws import FileTransferClient, FileTransferWSServer


def test_public_and_admin_web_routes(client) -> None:
    """Verify /, /cipher-lab, /admin/login, /admin/dashboard redirect, auth, and logout."""
    root_resp = client.get("/", follow_redirects=False)
    assert root_resp.status_code == 302
    assert "/cipher-lab" in root_resp.headers["Location"]

    lab_resp = client.get("/cipher-lab")
    assert lab_resp.status_code == 200
    lab_html = lab_resp.data.decode("utf-8")
    assert "Cipher Lab" in lab_html
    assert "caesar" in lab_html
    assert "vigenere" in lab_html
    assert "rail_fence" in lab_html
    assert "playfair" in lab_html
    assert "transposition" in lab_html

    # Unauthenticated admin dashboard must redirect to /admin/login
    unauth_dash = client.get("/admin/dashboard", follow_redirects=False)
    assert unauth_dash.status_code == 302
    assert "/admin/login" in unauth_dash.headers["Location"]

    login_get = client.get("/admin/login")
    assert login_get.status_code == 200
    assert "Đăng nhập Quản trị" in login_get.data.decode("utf-8")

    # Wrong password -> 401
    bad_login = client.post(
        "/admin/login",
        data={"username": "admin", "password": "WrongPassword"},
        follow_redirects=False,
    )
    assert bad_login.status_code == 401

    # Non-admin user -> 403
    non_admin_login = client.post(
        "/admin/login",
        data={"username": "user1", "password": "User@123"},
        follow_redirects=False,
    )
    assert non_admin_login.status_code == 403

    # Valid admin login -> redirects to /admin/dashboard and populates Flask session
    ok_login = client.post(
        "/admin/login",
        data={"username": "admin", "password": "Admin@123"},
        follow_redirects=False,
    )
    assert ok_login.status_code == 302
    assert "/admin/dashboard" in ok_login.headers["Location"]

    for admin_page in (
        "/admin/dashboard",
        "/admin/users",
        "/admin/keys",
        "/admin/files",
        "/admin/audit-logs",
    ):
        page_resp = client.get(admin_page)
        assert page_resp.status_code == 200

    # Flask session["auth_token"] also authenticates /api/admin/monitoring
    mon_via_session = client.get("/api/admin/monitoring")
    assert mon_via_session.status_code == 200

    # Logout clears session & revokes token
    logout_resp = client.get("/admin/logout", follow_redirects=False)
    assert logout_resp.status_code == 302
    assert "/admin/login" in logout_resp.headers["Location"]

    after_logout_dash = client.get("/admin/dashboard", follow_redirects=False)
    assert after_logout_dash.status_code == 302
    assert "/admin/login" in after_logout_dash.headers["Location"]


def test_websocket_three_concurrent_chunked_clients_and_tamper_detection(
    tmp_path: Path,
) -> None:
    """Connect 3 concurrent WebSocket clients uploading/downloading encrypted chunks."""
    ws_uploads = tmp_path / "ws_uploads"
    server = FileTransferWSServer(upload_dir=ws_uploads)
    port = server.start_background(host="127.0.0.1", port=0)
    assert port > 0

    async def _run_concurrent_transfers() -> list[dict]:
        async def _worker(idx: int) -> dict:
            src_file = tmp_path / f"client_{idx}_input.bin"
            dst_file = tmp_path / f"client_{idx}_output.bin"
            tamper_file = tmp_path / f"client_{idx}_tampered.bin"

            # 5-7 KB each so chunk_size=1024 sends multiple chunks per client
            plaintext = os.urandom(5120 + idx * 1024)
            src_file.write_bytes(plaintext)
            file_key = os.urandom(32)
            progress_events: list[tuple[int, int]] = []

            ws_client = FileTransferClient()
            try:
                ack = await ws_client.async_connect_and_handshake("127.0.0.1", port)
                assert ack["type"] == "dh_ack"
                assert ws_client.session_key is not None
                assert len(ws_client.session_key) == 32

                up_done = await ws_client.async_upload_file_chunked(
                    str(src_file),
                    metadata={"client_index": idx, "filename": src_file.name},
                    on_progress=lambda cur, total: progress_events.append((cur, total)),
                    chunk_size=1024,
                    file_id=f"concurrent_file_{idx}",
                    file_key=file_key,
                )
                assert up_done["type"] == "upload_done"
                assert up_done["is_mock"] is True
                assert up_done["total_chunks"] >= 5
                assert progress_events[-1] == (
                    up_done["total_chunks"],
                    up_done["total_chunks"],
                )

                dl_res = await ws_client.async_download_file_chunked(
                    file_id=f"concurrent_file_{idx}",
                    output_path=str(dst_file),
                    chunk_size=1024,
                    file_key=file_key,
                )
                assert dl_res["is_mock"] is True
                assert dl_res["integrity_ok"] is True
                assert dl_res["tamper_detected"] is False
                assert dst_file.read_bytes() == plaintext

                tamper_res = await ws_client.async_download_file_chunked(
                    file_id=f"concurrent_file_{idx}",
                    output_path=str(tamper_file),
                    tamper_test=True,
                    chunk_size=1024,
                    file_key=file_key,
                )
                assert tamper_res["integrity_ok"] is False
                assert tamper_res["tamper_detected"] is True

                return {
                    "client_idx": idx,
                    "session_key": ws_client.session_key,
                    "upload": up_done,
                    "download": dl_res,
                }
            finally:
                await ws_client.async_close()

        return await asyncio.gather(_worker(0), _worker(1), _worker(2))

    try:
        results = asyncio.run(_run_concurrent_transfers())
        assert len(results) == 3
        for idx, res in enumerate(results):
            assert (ws_uploads / f"concurrent_file_{idx}.enc").is_file()
            assert (ws_uploads / f"concurrent_file_{idx}.meta.json").is_file()
            assert res["upload"]["status"] == "ok"
            assert res["download"]["integrity_ok"] is True
    finally:
        server.stop()
