"""QThread worker for WebSocket DH + AES-GCM chunked file upload/download (Cau 3)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import math
import os
import ssl
import struct
import uuid
from pathlib import Path
from typing import Any

import websockets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PyQt5.QtCore import QThread, pyqtSignal

from desktop_app import config

# Standard RFC 3526 2048-bit MODP Group 14 prime matching backend FileCryptoShareService
DEFAULT_DH_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
DEFAULT_DH_G = 2
DEFAULT_CHUNK_SIZE = 64 * 1024


def _derive_dh_key(shared_secret: int) -> bytes:
    raw = shared_secret.to_bytes(
        max(1, (shared_secret.bit_length() + 7) // 8), "big"
    )
    return hashlib.sha256(raw).digest()


def _derive_chunk_nonce(base_nonce_8b: bytes, chunk_index: int) -> bytes:
    if len(base_nonce_8b) != 8:
        base_nonce_8b = hashlib.sha256(base_nonce_8b).digest()[:8]
    return base_nonce_8b + struct.pack(">I", int(chunk_index))


class FileTransferWorker(QThread):
    """Asynchronous WebSocket file transfer worker running inside a QThread."""

    progress = pyqtSignal(int, int, int, str)
    log_event = pyqtSignal(str)
    finished_ok = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(
        self,
        mode: str,
        ws_url: str | None = None,
        *,
        token: str | None = None,
        file_path: str | None = None,
        file_id: int | str | None = None,
        output_path: str | None = None,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        tamper_test: bool = False,
        file_key_b64: str | None = None,
        parent: Any = None,
    ) -> None:
        super().__init__(parent)
        self.mode = mode.strip().lower()
        self.ws_url = ws_url or config.WS_URL
        self.token = token or ""
        self.file_path = file_path or ""
        self.file_id = file_id
        self.output_path = output_path or ""
        self.chunk_size = max(1024, int(chunk_size))
        self.tamper_test = bool(tamper_test)
        self.file_key_b64 = file_key_b64

    def run(self) -> None:
        """Execute asyncio WebSocket workflow in a dedicated worker thread."""
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            result = loop.run_until_complete(self._execute())
            self.finished_ok.emit(result)
        except Exception as exc:
            self.log_event.emit(f"[ERROR] {exc}")
            self.failed.emit(str(exc))
        finally:
            loop.close()

    def _build_ssl_context(self) -> ssl.SSLContext | None:
        if not self.ws_url.lower().startswith("wss://"):
            return None
        ctx = ssl.create_default_context()
        if not config.VERIFY_SSL:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        elif Path(config.SSL_CERT_PATH).is_file():
            ctx.load_verify_locations(config.SSL_CERT_PATH)
        return ctx

    async def _send_json(self, ws: Any, frame: dict[str, Any]) -> None:
        await ws.send(json.dumps(frame))

    async def _recv_json(self, ws: Any) -> dict[str, Any]:
        raw = await ws.recv()
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise RuntimeError("Invalid JSON frame received from WebSocket server")
        if data.get("type") == "error" or data.get("success") is False:
            raise RuntimeError(data.get("message") or "WebSocket server error")
        return data

    async def _dh_handshake(self, ws: Any) -> tuple[bytes, dict[str, Any]]:
        self.log_event.emit(f"[WS] Connecting to {self.ws_url} ...")
        priv_exp = int.from_bytes(os.urandom(32), "big") | 1
        pub_val = pow(DEFAULT_DH_G, priv_exp, DEFAULT_DH_P)

        await self._send_json(
            ws,
            {
                "type": "dh_hello",
                "token": self.token,
                "p": str(DEFAULT_DH_P),
                "g": DEFAULT_DH_G,
                "client_public": str(pub_val),
            },
        )
        ack = await self._recv_json(ws)
        server_pub_raw = ack.get("server_public") or ack.get("public_key") or "2"
        p_raw = ack.get("p") or str(DEFAULT_DH_P)
        p_int = (
            int(p_raw, 16)
            if isinstance(p_raw, str) and p_raw.lower().startswith("0x")
            else int(p_raw)
        )
        server_pub = (
            int(server_pub_raw, 16)
            if isinstance(server_pub_raw, str)
            and server_pub_raw.lower().startswith("0x")
            else int(server_pub_raw)
        )
        shared_secret = pow(server_pub, priv_exp, p_int)
        session_key = _derive_dh_key(shared_secret)
        session_fp = hashlib.sha256(session_key).hexdigest()[:16].upper()
        self.log_event.emit(
            f"[DH] Handshake complete ({ack.get('type', 'dh_ack')}). Session key digest: {session_fp}..."
        )
        return session_key, ack

    async def _execute(self) -> dict[str, Any]:
        ssl_ctx = self._build_ssl_context()
        async with websockets.connect(
            self.ws_url,
            ssl=ssl_ctx,
            max_size=16 * 1024 * 1024,
            open_timeout=10,
        ) as ws:
            session_key, _ = await self._dh_handshake(ws)
            if self.mode == "upload":
                return await self._run_upload(ws, session_key)
            if self.mode == "download":
                return await self._run_download(ws, session_key)
            raise ValueError(f"Unsupported transfer mode: {self.mode}")

    async def _run_upload(self, ws: Any, session_key: bytes) -> dict[str, Any]:
        src = Path(self.file_path)
        if not src.is_file():
            raise FileNotFoundError(f"Upload file not found: {src}")

        raw_bytes = src.read_bytes()
        plaintext_size = len(raw_bytes)
        plaintext_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        total_chunks = max(1, math.ceil(plaintext_size / self.chunk_size))

        file_key = (
            base64.b64decode(self.file_key_b64)
            if self.file_key_b64
            else os.urandom(32)
        )
        base_nonce = os.urandom(8)
        base_nonce_b64 = base64.b64encode(base_nonce).decode("ascii")
        aes_gcm = AESGCM(file_key)

        encrypted_chunks: list[tuple[bytes, bytes]] = []
        for idx in range(total_chunks):
            start = idx * self.chunk_size
            end = min(plaintext_size, start + self.chunk_size)
            plain_chunk = raw_bytes[start:end]
            nonce = _derive_chunk_nonce(base_nonce, idx)
            encrypted_chunk = aes_gcm.encrypt(nonce, plain_chunk, b"")
            encrypted_chunks.append((nonce, encrypted_chunk))

        assembled_ciphertext = b"".join(c for _, c in encrypted_chunks)
        ciphertext_sha256 = hashlib.sha256(assembled_ciphertext).hexdigest()

        # Zero-Knowledge: wrap file_key client-side; never send plaintext file_key
        wrap_nonce = os.urandom(12)
        owner_wrapped_key_b64 = base64.b64encode(
            wrap_nonce + AESGCM(session_key).encrypt(wrap_nonce, file_key, None)
        ).decode("ascii")

        ws_file_id = str(self.file_id or uuid.uuid4().hex)
        enc_chunk_size = self.chunk_size + 16
        nonce_info = json.dumps(
            {
                "base_nonce_b64": base_nonce_b64,
                "encrypted": True,
                "ws_file_id": ws_file_id,
                "plain_chunk_size": self.chunk_size,
                "encrypted_chunk_size": enc_chunk_size,
                "chunks": total_chunks,
            }
        )
        metadata = {
            "original_filename": src.name,
            "file_size": plaintext_size,
            "ciphertext_size": len(assembled_ciphertext),
            "chunk_size": self.chunk_size,
            "total_chunks": total_chunks,
            "base_nonce_b64": base_nonce_b64,
            "plaintext_sha256": plaintext_sha256,
            "ciphertext_sha256": ciphertext_sha256,
            "ws_file_id": ws_file_id,
            "zero_knowledge": True,
        }
        metadata_b64 = base64.b64encode(json.dumps(metadata).encode("utf-8")).decode(
            "ascii"
        )

        self.log_event.emit(
            f"[AES-GCM] Generated 256-bit file_key & 8-byte base_nonce ({base_nonce.hex()})"
        )
        self.log_event.emit(
            f"[SHA-256] Plaintext={plaintext_sha256[:16]}... | Ciphertext={ciphertext_sha256[:16]}..."
        )

        await self._send_json(
            ws,
            {
                "type": "upload_init",
                "token": self.token,
                "file_id": ws_file_id,
                "filename": src.name,
                "file_size": len(assembled_ciphertext),
                "total_chunks": total_chunks,
                "chunk_size": self.chunk_size,
                "sha256_hash": ciphertext_sha256,
                "nonce_info": nonce_info,
                "base_nonce_b64": base_nonce_b64,
                "metadata_b64": metadata_b64,
                "owner_wrapped_key_b64": owner_wrapped_key_b64,
            },
        )
        ready = await self._recv_json(ws)
        transfer_id = ready.get("transfer_id") or ""
        ws_file_id = str(ready.get("file_id") or ws_file_id)
        self.log_event.emit(
            f"[UPLOAD] Ready (transfer_id={transfer_id}, file_id={ws_file_id}, chunks={total_chunks})"
        )

        for idx, (nonce, encrypted_chunk) in enumerate(encrypted_chunks):
            await self._send_json(
                ws,
                {
                    "type": "upload_chunk",
                    "transfer_id": transfer_id,
                    "file_id": ws_file_id,
                    "chunk_index": idx,
                    "total_chunks": total_chunks,
                    "nonce_b64": base64.b64encode(nonce).decode("ascii"),
                    "data_b64": base64.b64encode(encrypted_chunk).decode("ascii"),
                },
            )
            ack = await self._recv_json(ws)
            pct = int(((idx + 1) / total_chunks) * 100)
            status_text = (
                f"Uploaded chunk {idx + 1}/{total_chunks} (nonce={nonce.hex()[:12]}...)"
            )
            self.progress.emit(pct, idx + 1, total_chunks, status_text)
            if idx == 0 or (idx + 1) == total_chunks or (idx + 1) % 5 == 0:
                self.log_event.emit(
                    f"[CHUNK {idx + 1}/{total_chunks}] Sent {len(encrypted_chunk)}B | ack={ack.get('type', 'upload_progress')}"
                )

        await self._send_json(
            ws,
            {
                "type": "upload_complete",
                "transfer_id": transfer_id,
                "file_id": ws_file_id,
                "filename": src.name,
                "sha256_hash": ciphertext_sha256,
                "metadata_b64": metadata_b64,
                "owner_wrapped_key_b64": owner_wrapped_key_b64,
            },
        )
        done = await self._recv_json(ws)
        self.log_event.emit(
            f"[DONE] WS upload complete. ws_file_id={done.get('file_id')} verify={done.get('verify_status', 'VALID')}"
        )
        done.update(
            {
                "ws_file_id": ws_file_id,
                "filename": src.name,
                "file_key_b64": base64.b64encode(file_key).decode("ascii"),
                "sha256_hash": ciphertext_sha256,
                "plaintext_sha256": plaintext_sha256,
                "base_nonce_b64": base_nonce_b64,
                "nonce_info": nonce_info,
                "metadata_b64": metadata_b64,
                "owner_wrapped_key_b64": owner_wrapped_key_b64,
                "assembled_ciphertext": assembled_ciphertext,
            }
        )
        return done

    async def _run_download(self, ws: Any, session_key: bytes) -> dict[str, Any]:
        if self.file_id is None:
            raise ValueError("file_id is required for chunked download")

        await self._send_json(
            ws,
            {
                "type": "download_init",
                "token": self.token,
                "file_id": str(self.file_id),
                "chunk_size": self.chunk_size,
                "tamper_test": self.tamper_test,
            },
        )
        self.log_event.emit(
            f"[DOWNLOAD] Requested file_id={self.file_id} (tamper_test={self.tamper_test})"
        )

        chunks_buffer: dict[int, bytes] = {}
        expected_sha256 = ""
        filename = f"vault_file_{self.file_id}.bin"
        done_frame: dict[str, Any] = {}

        while True:
            frame = await self._recv_json(ws)
            ftype = frame.get("type", "")
            if ftype == "download_chunk":
                idx = int(frame.get("chunk_index", 0))
                total_chunks = max(1, int(frame.get("total_chunks", 1)))
                raw_chunk = base64.b64decode(
                    frame.get("data_b64")
                    or frame.get("ciphertext_b64")
                    or frame.get("chunk_b64")
                    or ""
                )
                chunks_buffer[idx] = raw_chunk
                pct = int((len(chunks_buffer) / total_chunks) * 100)
                self.progress.emit(
                    pct,
                    len(chunks_buffer),
                    total_chunks,
                    f"Downloaded chunk {len(chunks_buffer)}/{total_chunks}",
                )
                self.log_event.emit(
                    f"[CHUNK {idx + 1}/{total_chunks}] Received {len(raw_chunk)}B"
                    + (" [TAMPERED]" if frame.get("tampered") else "")
                )
            elif ftype == "download_done":
                done_frame = frame
                expected_sha256 = str(frame.get("sha256_hash") or "")
                filename = str(frame.get("filename") or filename)
                break
            else:
                self.log_event.emit(f"[WS] Frame: {ftype}")

        ordered_chunks = [chunks_buffer[i] for i in sorted(chunks_buffer)]
        assembled_ciphertext = b"".join(ordered_chunks)
        actual_sha256 = hashlib.sha256(assembled_ciphertext).hexdigest()

        integrity_ok = True
        if expected_sha256 and actual_sha256.lower() != expected_sha256.lower():
            integrity_ok = False
        if done_frame.get("tampered"):
            integrity_ok = False

        output_bytes = assembled_ciphertext
        decrypt_status = "ciphertext"
        if self.file_key_b64:
            try:
                file_key = base64.b64decode(self.file_key_b64)
                nonce_meta = json.loads(done_frame.get("nonce_info") or "{}")
                base_nonce_b64 = nonce_meta.get("base_nonce_b64")
                if base_nonce_b64:
                    base_nonce_8b = base64.b64decode(base_nonce_b64)
                    enc_chunk_size = int(
                        nonce_meta.get("encrypted_chunk_size") or (self.chunk_size + 16)
                    )
                    crypto_chunks = [
                        assembled_ciphertext[i : i + enc_chunk_size]
                        for i in range(0, len(assembled_ciphertext), enc_chunk_size)
                    ] or [b""]
                    aes_gcm = AESGCM(file_key)
                    plain_parts = [
                        aes_gcm.decrypt(
                            _derive_chunk_nonce(base_nonce_8b, idx), chunk, b""
                        )
                        for idx, chunk in enumerate(crypto_chunks)
                    ]
                    output_bytes = b"".join(plain_parts)
                    decrypt_status = "AES-GCM decrypted"
            except Exception as exc:
                integrity_ok = False
                decrypt_status = f"AES-GCM tag failure ({exc})"

        if self.output_path:
            Path(self.output_path).parent.mkdir(parents=True, exist_ok=True)
            Path(self.output_path).write_bytes(output_bytes)

        self.log_event.emit(
            f"[VERIFY] Ciphertext SHA-256={actual_sha256[:16]}... | Expected={expected_sha256[:16] if expected_sha256 else 'N/A'}... | Decrypt={decrypt_status} | Integrity={'VALID' if integrity_ok else 'FAILED'}"
        )

        done_frame.update(
            {
                "filename": filename,
                "bytes_received": len(assembled_ciphertext),
                "actual_sha256": actual_sha256,
                "expected_sha256": expected_sha256,
                "integrity_ok": integrity_ok,
                "decrypt_status": decrypt_status,
                "output_path": self.output_path,
            }
        )
        return done_frame
