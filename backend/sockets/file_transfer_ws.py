"""Real WebSocket server and client for chunked encrypted file transfer (Cau 3).

Owner: Thanh vien 2 (Cau 3 - Tho).
Integrates with FileCryptoShareService (Thanh vien 3 - Thu):
- Real Diffie-Hellman key exchange + HKDF-SHA256 session key derivation.
- Concurrent asyncio WebSocket server supporting >= 3 simultaneous clients.
- Chunked upload/download with AES-256-GCM per-chunk encryption (8B base nonce + 4B index).
- SHA-256 integrity verification and tamper detection.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import os
import ssl
import threading
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import websockets
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from websockets.exceptions import ConnectionClosed

from backend.config import Config
from backend.services.file_crypto_share_service import (
    DEFAULT_DH_GENERATOR,
    DEFAULT_DH_PRIME,
    FileCryptoShareService,
)


def _parse_int(value: Any, default: int) -> int:
    """Parse decimal or hex ('0x...') integer values safely."""
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise ValueError("Boolean is not a valid integer parameter.")
    if isinstance(value, int):
        return value
    raw = str(value).strip()
    return int(raw, 16) if raw.lower().startswith("0x") else int(raw)


class FileTransferWSServer:
    """Concurrent asyncio WebSocket server for DH handshake and chunked transfer."""

    def __init__(
        self,
        upload_dir: Path | str | None = None,
        crypto_service: FileCryptoShareService | None = None,
    ) -> None:
        self.upload_dir = Path(upload_dir) if upload_dir else Path(Config.UPLOAD_DIR)
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        self.crypto_service = crypto_service or FileCryptoShareService()

        self._loop: asyncio.AbstractEventLoop | None = None
        self._ws_server: Any = None
        self._stop_event: asyncio.Event | None = None
        self._ready_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.bound_port: int = 0

        self._sessions: dict[str, dict[str, Any]] = {}
        self._active_uploads: dict[str, dict[str, Any]] = {}
        self._completed_files: dict[str, dict[str, Any]] = {}

    def get_session_key(self, session_id: str) -> bytes | None:
        """Return the derived 32-byte DH session key for a given session_id."""
        with self._lock:
            session = self._sessions.get(session_id)
            return session["session_key"] if session else None

    def handle_dh_handshake(self, client_hello: dict[str, Any]) -> dict[str, Any]:
        """Perform real Diffie-Hellman handshake and derive a 32-byte HKDF-SHA256 session key."""
        try:
            p_int = _parse_int(client_hello.get("p"), DEFAULT_DH_PRIME)
            g_int = _parse_int(client_hello.get("g"), DEFAULT_DH_GENERATOR)
            client_pub_raw = (
                client_hello.get("client_public")
                or client_hello.get("public_key")
            )
            if client_pub_raw is None or str(client_pub_raw).strip() == "":
                return {
                    "type": "error",
                    "error_code": "MISSING_CLIENT_PUBLIC",
                    "message": "client_public is required for DH handshake.",
                }
            client_pub = _parse_int(client_pub_raw, 0)

            server_priv, server_pub = self.crypto_service.dh_generate_keypair(
                p=p_int, g=g_int
            )
            shared_secret = self.crypto_service.dh_compute_shared_secret(
                server_priv, client_pub, p=p_int
            )
            session_key = self.crypto_service.derive_session_key(shared_secret)
        except (TypeError, ValueError) as exc:
            return {
                "type": "error",
                "error_code": "DH_HANDSHAKE_FAILED",
                "message": f"Invalid DH handshake parameters: {exc}",
            }

        session_id = f"dh-{uuid.uuid4().hex[:12]}"
        with self._lock:
            self._sessions[session_id] = {
                "session_id": session_id,
                "p": p_int,
                "g": g_int,
                "server_public": server_pub,
                "client_public": client_pub,
                "session_key": session_key,
            }

        return {
            "type": "dh_ack",
            "session_id": session_id,
            "server_public": str(server_pub),
            "p": str(p_int),
            "g": g_int,
            "cipher": "AES-256-GCM",
            "kdf": "HKDF-SHA256",
            "status": "ok",
            "is_mock": False,
        }

    def handle_upload_init(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Initialize a chunked upload session buffer."""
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
                "chunk_size": int(payload.get("chunk_size") or 65536),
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
            "is_mock": False,
        }

    def handle_upload_chunk(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Validate and buffer an incoming encrypted chunk, reporting progress %."""
        transfer_id = str(payload.get("transfer_id") or "")
        try:
            chunk_index = int(payload.get("chunk_index", -1))
            encoded_chunk = (
                payload.get("data_b64")
                or payload.get("ciphertext_b64")
                or payload.get("chunk_b64")
                or ""
            )
            chunk_bytes = base64.b64decode(encoded_chunk)
        except (TypeError, ValueError) as exc:
            return {
                "type": "error",
                "error_code": "INVALID_CHUNK",
                "message": f"Malformed chunk payload: {exc}",
            }

        with self._lock:
            transfer = self._active_uploads.get(transfer_id)
            if transfer is None:
                return {
                    "type": "error",
                    "error_code": "TRANSFER_NOT_FOUND",
                    "message": "Unknown upload transfer_id.",
                }
            total = transfer["total_chunks"]
            if not 0 <= chunk_index < total:
                return {
                    "type": "error",
                    "error_code": "INVALID_CHUNK_INDEX",
                    "message": f"chunk_index {chunk_index} out of range [0, {total - 1}].",
                }
            transfer["chunks"][chunk_index] = chunk_bytes
            received = len(transfer["chunks"])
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
            "is_mock": False,
        }

    def handle_upload_complete(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Assemble chunks, verify ciphertext SHA-256, and persist encrypted file + manifest."""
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
        expected_total = transfer["total_chunks"]
        ordered_indices = sorted(transfer["chunks"].keys())
        if ordered_indices != list(range(expected_total)):
            return {
                "type": "error",
                "error_code": "INCOMPLETE_UPLOAD",
                "message": (
                    f"Missing chunks: received {len(ordered_indices)}/{expected_total}."
                ),
            }

        assembled = b"".join(transfer["chunks"][idx] for idx in ordered_indices)
        computed_sha256 = hashlib.sha256(assembled).hexdigest()
        expected_sha256 = str(
            payload.get("sha256_hash") or transfer.get("sha256_hash") or ""
        ).strip()

        if expected_sha256 and computed_sha256.lower() != expected_sha256.lower():
            return {
                "type": "error",
                "error_code": "SHA256_MISMATCH",
                "message": "Uploaded ciphertext SHA-256 does not match expected hash.",
            }

        final_sha256 = expected_sha256 or computed_sha256
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        enc_path = self.upload_dir / f"{file_id}.enc"
        meta_path = self.upload_dir / f"{file_id}.meta.json"
        enc_path.write_bytes(assembled)

        manifest = {
            "file_id": file_id,
            "filename": str(payload.get("filename") or transfer["filename"]),
            "stored_path": str(enc_path),
            "file_size": len(assembled),
            "total_chunks": len(ordered_indices),
            "sha256_hash": final_sha256,
            "signature_b64": str(
                payload.get("signature_b64") or transfer.get("signature_b64") or ""
            ),
            "metadata_b64": str(
                payload.get("metadata_b64") or transfer.get("metadata_b64") or ""
            ),
            "owner_wrapped_key_b64": str(
                payload.get("owner_wrapped_key_b64")
                or transfer.get("owner_wrapped_key_b64")
                or ""
            ),
            "nonce_info": str(
                payload.get("nonce_info") or transfer.get("nonce_info") or ""
            ),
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
            "sha256_hash": final_sha256,
            "total_chunks": manifest["total_chunks"],
            "verify_status": "VALID",
            "status": "ok",
            "is_mock": False,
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
        """Return a single download chunk for synchronous callers."""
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
        if not 0 <= chunk_index < total_chunks:
            return {
                "type": "error",
                "error_code": "INVALID_CHUNK_INDEX",
                "message": f"chunk_index {chunk_index} out of range [0, {total_chunks - 1}].",
            }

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
            "is_mock": False,
        }

    async def _client_handler(self, websocket: Any) -> None:
        """Handle concurrent WebSocket client sessions."""
        session_id: str | None = None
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
                    ack = self.handle_dh_handshake(frame)
                    if ack.get("type") == "dh_ack":
                        session_id = ack.get("session_id")
                    await websocket.send(json.dumps(ack))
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
                                    "is_mock": False,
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
                                else "VALID",
                                "status": "ok",
                                "is_mock": False,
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
        finally:
            _ = session_id

    async def start_async(
        self,
        host: str = "127.0.0.1",
        port: int = 8765,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        """Start asyncio WebSocket server until stop() is called."""
        self._loop = asyncio.get_running_loop()
        self._stop_event = asyncio.Event()
        self._ws_server = await websockets.serve(
            self._client_handler,
            host,
            port,
            ssl=ssl_context,
            max_size=16 * 1024 * 1024,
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

    def start_background(
        self,
        host: str = "127.0.0.1",
        port: int = 8765,
        ssl_context: ssl.SSLContext | None = None,
    ) -> int:
        """Launch WebSocket server in a daemon thread and return bound port."""
        self._ready_event.clear()

        def _runner() -> None:
            asyncio.run(self.start_async(host=host, port=port, ssl_context=ssl_context))

        self._thread = threading.Thread(target=_runner, daemon=True)
        self._thread.start()
        if not self._ready_event.wait(timeout=5.0):
            raise RuntimeError("Timed out starting FileTransferWSServer.")
        return self.bound_port

    def start(
        self,
        host: str = "127.0.0.1",
        port: int = 8765,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        """Start blocking WebSocket server loop."""
        try:
            asyncio.run(self.start_async(host=host, port=port, ssl_context=ssl_context))
        except KeyboardInterrupt:
            pass

    def stop(self) -> None:
        """Stop WebSocket server loop and join background thread."""
        if self._loop is not None and self._stop_event is not None:
            self._loop.call_soon_threadsafe(self._stop_event.set)
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)


class FileTransferClient:
    """WebSocket client performing real DH handshake and AES-256-GCM chunked transfers."""

    def __init__(self, crypto_service: FileCryptoShareService | None = None) -> None:
        self.crypto_service = crypto_service or FileCryptoShareService()
        self._ws: Any = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self.session_id: str | None = None
        self.session_key: bytes | None = None

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        if self._loop is None or self._loop.is_closed():
            self._loop = asyncio.new_event_loop()
        return self._loop

    async def async_connect_and_handshake(
        self,
        host: str = "127.0.0.1",
        port: int = 8765,
        ssl_context: ssl.SSLContext | None = None,
    ) -> dict[str, Any]:
        """Connect over WebSocket and complete real Diffie-Hellman key exchange."""
        scheme = "wss" if ssl_context is not None else "ws"
        uri = f"{scheme}://{host}:{port}"
        self._ws = await websockets.connect(
            uri, ssl=ssl_context, max_size=16 * 1024 * 1024
        )

        client_priv, client_pub = self.crypto_service.dh_generate_keypair(
            p=DEFAULT_DH_PRIME, g=DEFAULT_DH_GENERATOR
        )
        await self._ws.send(
            json.dumps(
                {
                    "type": "dh_hello",
                    "p": str(DEFAULT_DH_PRIME),
                    "g": DEFAULT_DH_GENERATOR,
                    "client_public": str(client_pub),
                }
            )
        )
        ack = json.loads(await self._ws.recv())
        if ack.get("type") != "dh_ack":
            raise RuntimeError(ack.get("message", "DH handshake failed."))

        p_int = _parse_int(ack.get("p"), DEFAULT_DH_PRIME)
        server_pub = _parse_int(ack.get("server_public"), 0)
        shared_secret = self.crypto_service.dh_compute_shared_secret(
            client_priv, server_pub, p=p_int
        )
        self.session_key = self.crypto_service.derive_session_key(shared_secret)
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
        """Encrypt file chunks with AES-256-GCM and upload them over WebSocket."""
        if self._ws is None:
            raise RuntimeError(
                "Client is not connected. Call connect_and_handshake first."
            )

        meta = dict(metadata or {})
        raw_data = Path(file_path).read_bytes()
        plaintext_sha256 = hashlib.sha256(raw_data).hexdigest()
        total_chunks = max(1, (len(raw_data) + chunk_size - 1) // chunk_size)
        fid = file_id or str(meta.get("file_id") or uuid.uuid4().hex)
        filename = str(meta.get("filename") or Path(file_path).name)

        effective_key = file_key if file_key is not None else self.session_key
        encrypted_chunks: list[tuple[bytes, bytes]] = []
        base_nonce_b64 = ""
        nonce_info = ""
        owner_wrapped_key_b64 = ""

        if effective_key is not None and len(effective_key) == 32:
            base_nonce = os.urandom(8)
            base_nonce_b64 = base64.b64encode(base_nonce).decode("ascii")
            for idx in range(total_chunks):
                piece = raw_data[idx * chunk_size : (idx + 1) * chunk_size]
                nonce = self.crypto_service.derive_chunk_nonce(base_nonce, idx)
                enc_piece = self.crypto_service.encrypt_chunk_gcm(
                    effective_key, base_nonce, idx, piece, b""
                )
                encrypted_chunks.append((nonce, enc_piece))

            assembled_payload = b"".join(c for _, c in encrypted_chunks)
            nonce_info = json.dumps(
                {
                    "base_nonce_b64": base_nonce_b64,
                    "encrypted": True,
                    "plain_chunk_size": chunk_size,
                    "encrypted_chunk_size": chunk_size + 16,
                    "chunks": total_chunks,
                    "key_source": "file_key" if file_key is not None else "session_key",
                }
            )
            if self.session_key is not None and len(self.session_key) == 32:
                wrap_nonce = os.urandom(12)
                owner_wrapped_key_b64 = base64.b64encode(
                    wrap_nonce
                    + AESGCM(self.session_key).encrypt(wrap_nonce, effective_key, None)
                ).decode("ascii")
        else:
            for idx in range(total_chunks):
                piece = raw_data[idx * chunk_size : (idx + 1) * chunk_size]
                encrypted_chunks.append((b"", piece))
            assembled_payload = raw_data
            nonce_info = json.dumps({"encrypted": False, "chunks": total_chunks})

        payload_sha256 = hashlib.sha256(assembled_payload).hexdigest()
        meta.update(
            {
                "original_filename": filename,
                "file_size": len(raw_data),
                "ciphertext_size": len(assembled_payload),
                "chunk_size": chunk_size,
                "total_chunks": total_chunks,
                "base_nonce_b64": base_nonce_b64,
                "plaintext_sha256": plaintext_sha256,
                "ciphertext_sha256": payload_sha256,
            }
        )
        metadata_b64 = base64.b64encode(
            json.dumps(meta, ensure_ascii=False).encode("utf-8")
        ).decode("ascii")

        await self._ws.send(
            json.dumps(
                {
                    "type": "upload_init",
                    "file_id": fid,
                    "filename": filename,
                    "total_chunks": total_chunks,
                    "file_size": len(assembled_payload),
                    "chunk_size": chunk_size,
                    "sha256_hash": payload_sha256,
                    "nonce_info": nonce_info,
                    "base_nonce_b64": base_nonce_b64,
                    "metadata_b64": metadata_b64,
                    "owner_wrapped_key_b64": owner_wrapped_key_b64,
                }
            )
        )
        ready = json.loads(await self._ws.recv())
        if ready.get("type") != "upload_ready":
            raise RuntimeError(ready.get("message", "Upload init failed."))
        transfer_id = ready["transfer_id"]

        for idx, (nonce, enc_piece) in enumerate(encrypted_chunks):
            frame: dict[str, Any] = {
                "type": "upload_chunk",
                "transfer_id": transfer_id,
                "file_id": ready["file_id"],
                "chunk_index": idx,
                "total_chunks": total_chunks,
                "data_b64": base64.b64encode(enc_piece).decode("ascii"),
            }
            if nonce:
                frame["nonce_b64"] = base64.b64encode(nonce).decode("ascii")

            await self._ws.send(json.dumps(frame))
            progress = json.loads(await self._ws.recv())
            if progress.get("type") == "error":
                raise RuntimeError(progress.get("message", "Upload chunk failed."))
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
                    "filename": filename,
                    "sha256_hash": payload_sha256,
                    "metadata_b64": metadata_b64,
                    "owner_wrapped_key_b64": owner_wrapped_key_b64,
                }
            )
        )
        done = json.loads(await self._ws.recv())
        if done.get("type") != "upload_done":
            raise RuntimeError(done.get("message", "Upload completion failed."))
        done["plaintext_sha256"] = plaintext_sha256
        done["base_nonce_b64"] = base_nonce_b64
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
        """Download chunks, verify SHA-256 + AES-256-GCM tags, decrypt, and save output."""
        if self._ws is None:
            raise RuntimeError(
                "Client is not connected. Call connect_and_handshake first."
            )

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
        sha256_ok = (
            bool(expected_sha256)
            and actual_sha256.lower() == expected_sha256.lower()
        )

        output_bytes = assembled
        decrypt_ok = True
        nonce_raw = str(done_frame.get("nonce_info") or "")
        if nonce_raw:
            try:
                nonce_meta = json.loads(nonce_raw)
            except json.JSONDecodeError:
                nonce_meta = {}
            if nonce_meta.get("encrypted") and nonce_meta.get("base_nonce_b64"):
                key_source = nonce_meta.get("key_source", "file_key")
                dec_key = (
                    file_key
                    if file_key is not None
                    else (self.session_key if key_source == "session_key" else None)
                )
                if dec_key is not None and len(dec_key) == 32:
                    try:
                        base_nonce_8b = base64.b64decode(nonce_meta["base_nonce_b64"])
                        enc_chunk_size = int(
                            nonce_meta.get("encrypted_chunk_size") or (chunk_size + 16)
                        )
                        crypto_chunks = [
                            assembled[i : i + enc_chunk_size]
                            for i in range(0, len(assembled), enc_chunk_size)
                        ] or [b""]
                        plain_parts = [
                            self.crypto_service.decrypt_chunk_gcm(
                                dec_key, base_nonce_8b, idx, enc_chunk, b""
                            )
                            for idx, enc_chunk in enumerate(crypto_chunks)
                        ]
                        output_bytes = b"".join(plain_parts)
                    except (InvalidTag, ValueError):
                        decrypt_ok = False

        integrity_ok = (
            sha256_ok
            and decrypt_ok
            and not bool(done_frame.get("tampered"))
        )
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_bytes(output_bytes)

        return {
            "file_id": str(file_id),
            "output_path": str(output_path),
            "filename": done_frame.get("filename"),
            "bytes_received": len(assembled),
            "plaintext_bytes": len(output_bytes) if decrypt_ok else 0,
            "total_chunks": len(ordered),
            "sha256_expected": expected_sha256,
            "sha256_actual": actual_sha256,
            "decrypt_ok": decrypt_ok,
            "integrity_ok": integrity_ok,
            "tamper_detected": not integrity_ok,
            "verify_status": "VALID" if integrity_ok else "TAMPERED",
            "is_mock": False,
        }

    async def async_close(self) -> None:
        """Close the WebSocket connection cleanly."""
        if self._ws is not None:
            await self._ws.close()
            self._ws = None

    def connect_and_handshake(
        self,
        host: str = "127.0.0.1",
        port: int = 8765,
        ssl_context: ssl.SSLContext | None = None,
    ) -> dict[str, Any]:
        """Synchronous wrapper for async_connect_and_handshake."""
        return self._ensure_loop().run_until_complete(
            self.async_connect_and_handshake(host, port, ssl_context=ssl_context)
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
        description="Run SecureFileVault WebSocket transfer server."
    )
    parser.add_argument("--host", default=Config.WS_HOST)
    parser.add_argument("--port", type=int, default=Config.WS_PORT)
    args = parser.parse_args()

    server = FileTransferWSServer(upload_dir=Config.UPLOAD_DIR)
    print(f"Starting FileTransferWSServer on ws://{args.host}:{args.port}")
    server.start(host=args.host, port=args.port)


if __name__ == "__main__":
    main()