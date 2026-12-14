"""Mock WebSocket server and client for chunked file transfer (Cau 3).

Owner: Thanh vien 2 (Cau 3 - Thu / Nhi / Tho).
Status: MOCK / STUB transport. Supports >= 3 concurrent asyncio WebSocket clients
sending/receiving chunks with progress % and mock verification state (no real DH/AES-GCM).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import threading
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import websockets
from websockets.exceptions import ConnectionClosed

from backend.config import Config


class FileTransferWSServer:
    """Concurrent mock WebSocket server for chunked upload and download."""

    def __init__(self, upload_dir: Path | str | None = None) -> None:
        self.upload_dir = Path(upload_dir) if upload_dir else Path(Config.UPLOAD_DIR)
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ws_server: Any = None
        self._stop_event: asyncio.Event | None = None
        self._ready_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.bound_port: int = 0
        self._active_uploads: dict[str, dict[str, Any]] = {}
        self._completed_files: dict[str, dict[str, Any]] = {}

    def handle_dh_handshake(self, client_hello: dict[str, Any]) -> dict[str, Any]:
        """Return mock DH handshake acknowledgement without real modular arithmetic."""
        # TODO: [Cau 3 - Thanh vien 2] tu cai dat thuat toan that tai day
        return {
            "type": "dh_ack",
            "session_id": f"mock-{uuid.uuid4().hex[:12]}",
            "server_public": "2",
            "p": str(client_hello.get("p") or "23"),
            "g": int(client_hello.get("g") or 2),
            "cipher": "AES-256-GCM (MOCK)",
            "status": "ok",
            "is_mock": True,
        }

    def handle_upload_init(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Initialize a mock chunked upload buffer."""
        # TODO: [Cau 3 - Thanh vien 2] tu cai dat thuat toan that tai day
        transfer_id = uuid.uuid4().hex
        file_id = str(payload.get("file_id") or uuid.uuid4().hex)
        total_chunks = max(1, int(payload.get("total_chunks") or 1))
        nonce_info = str(payload.get("nonce_info") or "")
        if not nonce_info and payload.get("base_nonce_b64"):
            nonce_info = json.dumps({"base_nonce_b64": payload["base_nonce_b64"]})
        with self._lock:
            self._active_uploads[transfer_id] = {
                "transfer_id": transfer_id,
                "file_id": file_id,
                "filename": str(payload.get("filename") or f"{file_id}.bin"),
                "total_chunks": total_chunks,
                "file_size": int(payload.get("file_size") or 0),
                "metadata_b64": str(payload.get("metadata_b64") or ""),
                "owner_wrapped_key_b64": str(
                    payload.get("owner_wrapped_key_b64") or ""
                ),
                "nonce_info": nonce_info,
                "sha256_hash": str(payload.get("sha256_hash") or ""),
                "signature_b64": str(payload.get("signature_b64") or ""),
                "chunks": {},
            }
        return {
            "type": "upload_ready",
            "transfer_id": transfer_id,
            "file_id": file_id,
            "total_chunks": total_chunks,
            "is_mock": True,
        }

    def handle_upload_chunk(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Buffer an incoming upload chunk and report percentage progress."""
        # TODO: [Cau 3 - Thanh vien 2] tu cai dat thuat toan that tai day
        transfer_id = str(payload.get("transfer_id") or "")
        chunk_index = int(payload.get("chunk_index", 0))
        encoded_chunk = (
            payload.get("data_b64")
            or payload.get("ciphertext_b64")
            or payload.get("chunk_b64")
            or ""
        )
        chunk_bytes = base64.b64decode(encoded_chunk)

        with self._lock:
            transfer = self._active_uploads.get(transfer_id)
            if transfer is None:
                return {
                    "type": "error",
                    "error_code": "TRANSFER_NOT_FOUND",
                    "message": "Unknown upload transfer_id.",
                }
            transfer["chunks"][chunk_index] = chunk_bytes
            received = len(transfer["chunks"])
            total = transfer["total_chunks"]
            file_id = transfer["file_id"]

        percent = min(100, int((received * 100) / max(1, total)))
        return {
            "type": "upload_progress",
            "transfer_id": transfer_id,
            "file_id": file_id,
            "chunk_index": chunk_index,
            "received_chunks": received,
            "total_chunks": total,
            "percent": percent,
            "is_mock": True,
        }

    def handle_upload_complete(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Persist assembled chunks for download demo and return mock verified status."""
        # TODO: [Cau 3 - Thanh vien 2] tu cai dat thuat toan that tai day
        transfer_id = str(payload.get("transfer_id") or "")
        with self._lock:
            transfer = self._active_uploads.pop(transfer_id, None)
        if transfer is None:
            return {
                "type": "error",
                "error_code": "TRANSFER_NOT_FOUND",
                "message": "Unknown upload transfer_id.",
            }

        file_id = transfer["file_id"]
        ordered_indices = sorted(transfer["chunks"].keys())
        assembled = b"".join(transfer["chunks"][idx] for idx in ordered_indices)
        computed_sha256 = hashlib.sha256(assembled).hexdigest()
        sha256_hash = str(
            payload.get("sha256_hash") or transfer.get("sha256_hash") or computed_sha256
        )

        self.upload_dir.mkdir(parents=True, exist_ok=True)
        enc_path = self.upload_dir / f"{file_id}.enc"
        meta_path = self.upload_dir / f"{file_id}.meta.json"
        enc_path.write_bytes(assembled)

        manifest = {
            "file_id": file_id,
            "filename": transfer["filename"],
            "stored_path": str(enc_path),
            "file_size": len(assembled),
            "total_chunks": len(ordered_indices) or 1,
            "sha256_hash": sha256_hash,
            "signature_b64": str(
                payload.get("signature_b64") or transfer.get("signature_b64") or ""
            ),
            "metadata_b64": transfer["metadata_b64"],
            "owner_wrapped_key_b64": transfer["owner_wrapped_key_b64"],
            "nonce_info": transfer["nonce_info"],
        }
        meta_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        with self._lock:
            self._completed_files[file_id] = manifest

        return {
            "type": "upload_done",
            "transfer_id": transfer_id,
            "file_id": file_id,
            "stored_path": str(enc_path),
            "bytes_written": len(assembled),
            "sha256_hash": sha256_hash,
            "total_chunks": manifest["total_chunks"],
            "verify_status": "MOCK_VALID",
            "status": "ok",
            "is_mock": True,
        }

    def _load_file_for_download(
        self, file_id: str
    ) -> tuple[bytes, dict[str, Any]] | None:
        with self._lock:
            manifest = dict(self._completed_files.get(file_id) or {})

        meta_path = self.upload_dir / f"{file_id}.meta.json"
        enc_path = self.upload_dir / f"{file_id}.enc"
        if not manifest and meta_path.is_file():
            manifest = json.loads(meta_path.read_text(encoding="utf-8"))
        if manifest and Path(manifest.get("stored_path", "")).is_file():
            return Path(manifest["stored_path"]).read_bytes(), manifest
        if enc_path.is_file():
            data = enc_path.read_bytes()
            return data, {
                "file_id": file_id,
                "filename": f"{file_id}.enc",
                "file_size": len(data),
                "sha256_hash": hashlib.sha256(data).hexdigest(),
                "nonce_info": "",
            }
        return None

    def handle_download_chunk(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Return a single mock download chunk for synchronous callers."""
        # TODO: [Cau 3 - Thanh vien 2] tu cai dat thuat toan that tai day
        file_id = str(payload.get("file_id") or "")
        chunk_index = int(payload.get("chunk_index", 0))
        chunk_size = max(1, int(payload.get("chunk_size") or 65536))
        tamper_test = bool(payload.get("tamper_test", False))
        loaded = self._load_file_for_download(file_id)
        if loaded is None:
            return {
                "type": "error",
                "error_code": "FILE_NOT_FOUND",
                "message": f"File '{file_id}' not found.",
            }
        raw_bytes, _ = loaded
        total_chunks = max(1, (len(raw_bytes) + chunk_size - 1) // chunk_size)
        start = chunk_index * chunk_size
        chunk = raw_bytes[start : start + chunk_size]
        tampered = False
        if tamper_test and chunk_index == 0 and len(chunk) > 0:
            chunk = bytes([chunk[0] ^ 0xFF]) + chunk[1:]
            tampered = True
        return {
            "type": "download_chunk",
            "file_id": file_id,
            "chunk_index": chunk_index,
            "total_chunks": total_chunks,
            "data_b64": base64.b64encode(chunk).decode("ascii"),
            "tampered": tampered,
            "is_mock": True,
        }

    async def _client_handler(self, websocket: Any) -> None:
        """Handle concurrent mock WebSocket client sessions."""
        try:
            async for raw_msg in websocket:
                try:
                    frame = json.loads(raw_msg)
                except json.JSONDecodeError:
                    await websocket.send(
                        json.dumps(
                            {
                                "type": "error",
                                "error_code": "INVALID_JSON",
                                "message": "Invalid JSON frame.",
                            }
                        )
                    )
                    continue

                msg_type = frame.get("type")
                if msg_type == "dh_hello":
                    await websocket.send(json.dumps(self.handle_dh_handshake(frame)))
                elif msg_type == "upload_init":
                    await websocket.send(json.dumps(self.handle_upload_init(frame)))
                elif msg_type == "upload_chunk":
                    await websocket.send(json.dumps(self.handle_upload_chunk(frame)))
                elif msg_type == "upload_complete":
                    await websocket.send(json.dumps(self.handle_upload_complete(frame)))
                elif msg_type == "download_init":
                    file_id = str(frame.get("file_id") or "")
                    chunk_size = max(1, int(frame.get("chunk_size") or 65536))
                    tamper_test = bool(frame.get("tamper_test", False))
                    loaded = self._load_file_for_download(file_id)
                    if loaded is None:
                        await websocket.send(
                            json.dumps(
                                {
                                    "type": "error",
                                    "error_code": "FILE_NOT_FOUND",
                                    "message": f"File '{file_id}' not found.",
                                }
                            )
                        )
                        continue

                    raw_bytes, manifest = loaded
                    total_chunks = max(
                        1, (len(raw_bytes) + chunk_size - 1) // chunk_size
                    )
                    for idx in range(total_chunks):
                        chunk = raw_bytes[idx * chunk_size : (idx + 1) * chunk_size]
                        tampered = False
                        if tamper_test and idx == 0 and len(chunk) > 0:
                            chunk = bytes([chunk[0] ^ 0xFF]) + chunk[1:]
                            tampered = True
                        await websocket.send(
                            json.dumps(
                                {
                                    "type": "download_chunk",
                                    "file_id": file_id,
                                    "chunk_index": idx,
                                    "total_chunks": total_chunks,
                                    "percent": min(
                                        100, int(((idx + 1) * 100) / total_chunks)
                                    ),
                                    "data_b64": base64.b64encode(chunk).decode("ascii"),
                                    "tampered": tampered,
                                    "is_mock": True,
                                }
                            )
                        )

                    await websocket.send(
                        json.dumps(
                            {
                                "type": "download_done",
                                "file_id": file_id,
                                "filename": manifest.get("filename", f"{file_id}.enc"),
                                "file_size": len(raw_bytes),
                                "total_chunks": total_chunks,
                                "sha256_hash": manifest.get("sha256_hash")
                                or hashlib.sha256(raw_bytes).hexdigest(),
                                "signature_b64": manifest.get("signature_b64", ""),
                                "metadata_b64": manifest.get("metadata_b64", ""),
                                "owner_wrapped_key_b64": manifest.get(
                                    "owner_wrapped_key_b64", ""
                                ),
                                "nonce_info": manifest.get("nonce_info", ""),
                                "tamper_test": tamper_test,
                                "tampered": tamper_test,
                                "verify_status": "TAMPERED"
                                if tamper_test
                                else "MOCK_VALID",
                                "status": "ok",
                                "is_mock": True,
                            }
                        )
                    )
                else:
                    await websocket.send(
                        json.dumps(
                            {
                                "type": "error",
                                "error_code": "UNKNOWN_FRAME",
                                "message": f"Unsupported frame type: {msg_type}",
                            }
                        )
                    )
        except ConnectionClosed:
            return

    async def start_async(self, host: str = "127.0.0.1", port: int = 8765) -> None:
        """Start asyncio WebSocket server until stop() is called."""
        self._loop = asyncio.get_running_loop()
        self._stop_event = asyncio.Event()
        self._ws_server = await websockets.serve(
            self._client_handler, host, port, max_size=16 * 1024 * 1024
        )
        if self._ws_server.sockets:
            self.bound_port = int(self._ws_server.sockets[0].getsockname()[1])
        else:
            self.bound_port = port
        self._ready_event.set()
        try:
            await self._stop_event.wait()
        finally:
            self._ws_server.close()
            await self._ws_server.wait_closed()

    def start_background(self, host: str = "127.0.0.1", port: int = 8765) -> int:
        """Launch mock WebSocket server in a daemon thread and return bound port."""
        self._ready_event.clear()

        def _runner() -> None:
            asyncio.run(self.start_async(host=host, port=port))

        self._thread = threading.Thread(target=_runner, daemon=True)
        self._thread.start()
        if not self._ready_event.wait(timeout=5.0):
            raise RuntimeError("Timed out starting FileTransferWSServer.")
        return self.bound_port

    def start(self, host: str = "127.0.0.1", port: int = 8765) -> None:
        """Start blocking WebSocket server loop."""
        try:
            asyncio.run(self.start_async(host=host, port=port))
        except KeyboardInterrupt:
            pass

    def stop(self) -> None:
        """Stop WebSocket server loop and join background thread."""
        if self._loop is not None and self._stop_event is not None:
            self._loop.call_soon_threadsafe(self._stop_event.set)
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)


class FileTransferClient:
    """Mock WebSocket client supporting async and sync chunked transfers."""

    def __init__(self) -> None:
        self._ws: Any = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self.session_id: str | None = None
        self.session_key: bytes | None = None

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        if self._loop is None or self._loop.is_closed():
            self._loop = asyncio.new_event_loop()
        return self._loop

    async def async_connect_and_handshake(
        self, host: str = "127.0.0.1", port: int = 8765
    ) -> dict[str, Any]:
        """Connect over WebSocket and exchange mock DH hello/ack frames."""
        # TODO: [Cau 3 - Thanh vien 2] tu cai dat thuat toan that tai day
        uri = f"ws://{host}:{port}"
        self._ws = await websockets.connect(uri, max_size=16 * 1024 * 1024)
        await self._ws.send(
            json.dumps({"type": "dh_hello", "client_public": "8", "p": "23", "g": 5})
        )
        ack = json.loads(await self._ws.recv())
        if ack.get("type") != "dh_ack":
            raise RuntimeError(ack.get("message", "Mock DH handshake failed."))
        self.session_key = b"[MOCK-DH-SESSION-KEY-32-BYTES!!]"[:32]
        self.session_id = ack.get("session_id")
        return ack

    async def async_upload_file_chunked(
        self,
        file_path: str,
        metadata: dict[str, Any] | None = None,
        on_progress: Callable[[int, int], None] | None = None,
        chunk_size: int = 65536,
        file_id: str | None = None,
        file_key: bytes | None = None,
    ) -> dict[str, Any]:
        """Upload file in chunks over WebSocket using mock framing."""
        # TODO: [Cau 3 - Thanh vien 2] tu cai dat thuat toan that tai day
        _ = file_key
        if self._ws is None:
            raise RuntimeError("Client is not connected. Call connect_and_handshake first.")

        meta = dict(metadata or {})
        raw_data = Path(file_path).read_bytes()
        total_chunks = max(1, (len(raw_data) + chunk_size - 1) // chunk_size)
        sha256_hash = hashlib.sha256(raw_data).hexdigest()
        fid = file_id or str(meta.get("file_id") or uuid.uuid4().hex)

        await self._ws.send(
            json.dumps(
                {
                    "type": "upload_init",
                    "file_id": fid,
                    "filename": meta.get("filename") or Path(file_path).name,
                    "total_chunks": total_chunks,
                    "file_size": len(raw_data),
                    "chunk_size": chunk_size,
                    "sha256_hash": sha256_hash,
                }
            )
        )
        ready = json.loads(await self._ws.recv())
        if ready.get("type") != "upload_ready":
            raise RuntimeError(ready.get("message", "Upload init failed."))
        transfer_id = ready["transfer_id"]

        for idx in range(total_chunks):
            piece = raw_data[idx * chunk_size : (idx + 1) * chunk_size]
            await self._ws.send(
                json.dumps(
                    {
                        "type": "upload_chunk",
                        "transfer_id": transfer_id,
                        "file_id": ready["file_id"],
                        "chunk_index": idx,
                        "total_chunks": total_chunks,
                        "data_b64": base64.b64encode(piece).decode("ascii"),
                    }
                )
            )
            progress = json.loads(await self._ws.recv())
            if on_progress is not None:
                on_progress(
                    int(progress.get("received_chunks", idx + 1)),
                    int(progress.get("total_chunks", total_chunks)),
                )

        await self._ws.send(
            json.dumps(
                {
                    "type": "upload_complete",
                    "transfer_id": transfer_id,
                    "file_id": ready["file_id"],
                    "sha256_hash": sha256_hash,
                }
            )
        )
        done = json.loads(await self._ws.recv())
        if done.get("type") != "upload_done":
            raise RuntimeError(done.get("message", "Upload completion failed."))
        return done

    async def async_download_file_chunked(
        self,
        file_id: str,
        output_path: str,
        on_progress: Callable[[int, int], None] | None = None,
        tamper_test: bool = False,
        chunk_size: int = 65536,
        file_key: bytes | None = None,
    ) -> dict[str, Any]:
        """Download mock file chunks, check SHA-256 / tamper flag, and save output."""
        # TODO: [Cau 3 - Thanh vien 2] tu cai dat thuat toan that tai day
        _ = file_key
        if self._ws is None:
            raise RuntimeError("Client is not connected. Call connect_and_handshake first.")

        await self._ws.send(
            json.dumps(
                {
                    "type": "download_init",
                    "file_id": str(file_id),
                    "chunk_size": chunk_size,
                    "tamper_test": bool(tamper_test),
                }
            )
        )

        chunks: dict[int, bytes] = {}
        done_frame: dict[str, Any] = {}
        while True:
            frame = json.loads(await self._ws.recv())
            ftype = frame.get("type")
            if ftype == "error":
                raise RuntimeError(frame.get("message", "Download error."))
            if ftype == "download_chunk":
                idx = int(frame["chunk_index"])
                total = int(frame["total_chunks"])
                chunks[idx] = base64.b64decode(frame["data_b64"])
                if on_progress is not None:
                    on_progress(len(chunks), total)
            elif ftype == "download_done":
                done_frame = frame
                break

        ordered = [chunks[i] for i in sorted(chunks.keys())]
        assembled = b"".join(ordered)
        actual_sha256 = hashlib.sha256(assembled).hexdigest()
        expected_sha256 = str(done_frame.get("sha256_hash") or "")
        integrity_ok = (
            bool(expected_sha256)
            and actual_sha256.lower() == expected_sha256.lower()
            and not done_frame.get("tampered")
        )
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_bytes(assembled)

        return {
            "file_id": str(file_id),
            "output_path": str(output_path),
            "filename": done_frame.get("filename"),
            "bytes_received": len(assembled),
            "total_chunks": len(ordered),
            "sha256_expected": expected_sha256,
            "sha256_actual": actual_sha256,
            "integrity_ok": integrity_ok,
            "tamper_detected": not integrity_ok,
            "is_mock": True,
        }

    async def async_close(self) -> None:
        """Close the WebSocket connection cleanly."""
        if self._ws is not None:
            await self._ws.close()
            self._ws = None

    def connect_and_handshake(
        self, host: str = "127.0.0.1", port: int = 8765
    ) -> dict[str, Any]:
        """Synchronous wrapper for async_connect_and_handshake."""
        return self._ensure_loop().run_until_complete(
            self.async_connect_and_handshake(host, port)
        )

    def upload_file_chunked(
        self,
        file_path: str,
        metadata: dict[str, Any] | None = None,
        on_progress: Callable[[int, int], None] | None = None,
        chunk_size: int = 65536,
        file_id: str | None = None,
        file_key: bytes | None = None,
    ) -> dict[str, Any]:
        """Synchronous wrapper for async_upload_file_chunked."""
        return self._ensure_loop().run_until_complete(
            self.async_upload_file_chunked(
                file_path,
                metadata=metadata,
                on_progress=on_progress,
                chunk_size=chunk_size,
                file_id=file_id,
                file_key=file_key,
            )
        )

    def download_file_chunked(
        self,
        file_id: str,
        output_path: str,
        on_progress: Callable[[int, int], None] | None = None,
        tamper_test: bool = False,
        chunk_size: int = 65536,
        file_key: bytes | None = None,
    ) -> dict[str, Any]:
        """Synchronous wrapper for async_download_file_chunked."""
        return self._ensure_loop().run_until_complete(
            self.async_download_file_chunked(
                file_id,
                output_path,
                on_progress=on_progress,
                tamper_test=tamper_test,
                chunk_size=chunk_size,
                file_key=file_key,
            )
        )

    def close(self) -> None:
        """Close synchronous client connection and event loop."""
        if self._loop is not None and not self._loop.is_closed():
            if self._ws is not None:
                self._loop.run_until_complete(self.async_close())
            self._loop.close()
            self._loop = None


def main() -> None:
    """CLI entrypoint for `python -m backend.sockets.file_transfer_ws`."""
    Config.reload(override=False)
    parser = argparse.ArgumentParser(
        description="Run SecureFileVault mock WebSocket transfer server."
    )
    parser.add_argument("--host", default=Config.WS_HOST)
    parser.add_argument("--port", type=int, default=Config.WS_PORT)
    args = parser.parse_args()

    server = FileTransferWSServer(upload_dir=Config.UPLOAD_DIR)
    print(f"Starting FileTransferWSServer (Mock) on ws://{args.host}:{args.port}")
    server.start(host=args.host, port=args.port)


if __name__ == "__main__":
    main()
