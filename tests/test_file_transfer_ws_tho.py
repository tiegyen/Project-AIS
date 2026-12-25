"""Unit & integration tests for Cau 3 WebSocket DH + AES-GCM chunked transfer (Tho)."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

from backend.sockets.file_transfer_ws import FileTransferClient, FileTransferWSServer


def test_ws_dh_handshake_and_concurrent_encrypted_chunk_transfer(tmp_path: Path) -> None:
    """Verify real DH key agreement, 3 concurrent clients, AES-GCM chunks, and tamper detection."""
    ws_uploads = tmp_path / "ws_uploads"
    server = FileTransferWSServer(upload_dir=ws_uploads)
    port = server.start_background(host="127.0.0.1", port=0)
    assert port > 0

    async def _run_all() -> list[dict]:
        async def _worker(idx: int) -> dict:
            src_file = tmp_path / f"tho_client_{idx}_in.bin"
            dst_file = tmp_path / f"tho_client_{idx}_out.bin"
            tamper_file = tmp_path / f"tho_client_{idx}_tampered.bin"

            plaintext = os.urandom(5120 + idx * 1024)
            src_file.write_bytes(plaintext)
            file_key = os.urandom(32)
            progress_events: list[tuple[int, int]] = []

            ws_client = FileTransferClient()
            try:
                ack = await ws_client.async_connect_and_handshake("127.0.0.1", port)
                assert ack["type"] == "dh_ack"
                assert ack["is_mock"] is False
                assert ws_client.session_key is not None
                assert len(ws_client.session_key) == 32
                assert server.get_session_key(ack["session_id"]) == ws_client.session_key

                up_done = await ws_client.async_upload_file_chunked(
                    str(src_file),
                    metadata={"client_index": idx, "filename": src_file.name},
                    on_progress=lambda cur, total: progress_events.append((cur, total)),
                    chunk_size=1024,
                    file_id=f"tho_file_{idx}",
                    file_key=file_key,
                )
                assert up_done["type"] == "upload_done"
                assert up_done["is_mock"] is False
                assert up_done["verify_status"] == "VALID"
                assert up_done["total_chunks"] >= 5
                assert progress_events[-1] == (
                    up_done["total_chunks"],
                    up_done["total_chunks"],
                )

                # File lưu trên server phải là bản mã, không được trùng plaintext
                stored_enc = ws_uploads / f"tho_file_{idx}.enc"
                assert stored_enc.is_file()
                assert stored_enc.read_bytes() != plaintext

                dl_res = await ws_client.async_download_file_chunked(
                    file_id=f"tho_file_{idx}",
                    output_path=str(dst_file),
                    chunk_size=1024,
                    file_key=file_key,
                )
                assert dl_res["is_mock"] is False
                assert dl_res["decrypt_ok"] is True
                assert dl_res["integrity_ok"] is True
                assert dl_res["tamper_detected"] is False
                assert dst_file.read_bytes() == plaintext

                tamper_res = await ws_client.async_download_file_chunked(
                    file_id=f"tho_file_{idx}",
                    output_path=str(tamper_file),
                    tamper_test=True,
                    chunk_size=1024,
                    file_key=file_key,
                )
                assert tamper_res["integrity_ok"] is False
                assert tamper_res["tamper_detected"] is True
                return dl_res
            finally:
                await ws_client.async_close()

        return await asyncio.gather(_worker(0), _worker(1), _worker(2))

    try:
        results = asyncio.run(_run_all())
        assert len(results) == 3
    finally:
        server.stop()