"""Chunked file transfer server and client over Socket or Tornado WebSocket (Cau 3).

Owner: Thanh vien 2 (Cau 3 - Thu / Nhi / Tho).
Constraints:
- Must use Socket or Tornado WebSocket (do NOT replace with REST API).
- Must support at least 3 concurrent clients uploading/downloading by chunks.
- Channel must use self-implemented Diffie-Hellman session keys.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any


class FileTransferWSServer:
    """Concurrent Socket/WebSocket server for chunked encrypted file upload and download."""

    def start(self, host: str = "127.0.0.1", port: int = 8765) -> None:
        """Start the server loop supporting at least 3 concurrent clients."""
        raise NotImplementedError("TODO: implement WebSocket/Socket server start")

    def stop(self) -> None:
        """Gracefully shut down active client connections and server socket."""
        raise NotImplementedError("TODO: implement server shutdown")

    def handle_dh_handshake(self, client_hello: dict[str, Any]) -> dict[str, Any]:
        """Perform server-side Diffie-Hellman key exchange for the transport channel."""
        raise NotImplementedError("TODO: implement DH handshake handler")

    def handle_upload_chunk(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Receive and store a single encrypted chunk without plaintext visibility."""
        raise NotImplementedError("TODO: implement chunk upload handler")

    def handle_download_chunk(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Fetch and return a requested encrypted chunk and metadata."""
        raise NotImplementedError("TODO: implement chunk download handler")


class FileTransferClient:
    """Client helper used by Desktop UI to stream encrypted chunks to the server."""

    def connect_and_handshake(self, host: str = "127.0.0.1", port: int = 8765) -> None:
        """Open Socket/WebSocket connection and complete DH session key agreement."""
        raise NotImplementedError("TODO: implement client connection and DH handshake")

    def upload_file_chunked(
        self,
        file_path: str,
        metadata: dict[str, Any],
        on_progress: Callable[[int, int], None] | None = None,
    ) -> dict[str, Any]:
        """Encrypt and upload file in chunks with optional progress callback."""
        raise NotImplementedError("TODO: implement chunked upload client")

    def download_file_chunked(
        self,
        file_id: str,
        output_path: str,
        on_progress: Callable[[int, int], None] | None = None,
    ) -> dict[str, Any]:
        """Download file chunks, decrypt, and return manifest for signature verification."""
        raise NotImplementedError("TODO: implement chunked download client")
