"""Authenticated, streaming file encryption (AES-256-GCM).

File format "MRV1" (all integers big-endian):

    header
      magic        4  b"MRV1"
      version      1  1
      kind_len     1
      kind         n  ASCII label, e.g. b"video:3fa9c0d1e2b4a6f8" - binds the
                      file to its role AND its meeting, so files cannot be
                      swapped between meetings without detection
      file_id     16  random
      base_nonce   8  random
      wrap_nonce  12  random
      wrapped_dek 48  per-file 256-bit data key, AES-GCM-wrapped with the
                      master key-encryption key (AAD = everything above)
    chunks (repeated)
      ct_len       4  length of ciphertext incl. 16-byte tag
      ciphertext      AES-GCM(dek, nonce = base_nonce||counter32,
                              aad = file_id||counter64||final_flag)

Properties
  * every chunk is authenticated; any modified byte fails decryption
  * chunks cannot be reordered (counter in nonce + AAD)
  * truncation is detected: the last chunk carries final_flag=1
  * a crash mid-recording loses at most the unflushed tail; such a file can
    be opened with allow_truncated=True for recovery
  * destroying the 48-byte wrapped key destroys the whole file
"""
from __future__ import annotations

import hashlib
import hmac
import io
import os
import secrets
import struct
import threading
import time
from pathlib import Path
from typing import Iterator

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidTag

MAGIC = b"MRV1"
VERSION = 1
CHUNK_SIZE = 1 << 20          # 1 MiB plaintext per chunk
TAG = 16
_MAX_CT = CHUNK_SIZE + TAG + 64


class IntegrityError(Exception):
    """Raised when a file fails authentication, is truncated, or is the wrong kind."""


def hkdf(master: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(master)


def _header_prefix(kind: bytes, file_id: bytes) -> bytes:
    return MAGIC + bytes([VERSION, len(kind)]) + kind + file_id


def _chunk_nonce(base: bytes, idx: int) -> bytes:
    if idx >= 1 << 32:
        raise OverflowError("too many chunks")
    return base + struct.pack(">I", idx)


def _chunk_aad(file_id: bytes, idx: int, final: bool) -> bytes:
    return file_id + struct.pack(">QB", idx, 1 if final else 0)


def _new_header(kek: bytes, kind: str):
    kind_b = kind.encode("ascii")
    if len(kind_b) > 255:
        raise ValueError("kind label too long")
    file_id = secrets.token_bytes(16)
    base_nonce = secrets.token_bytes(8)
    wrap_nonce = secrets.token_bytes(12)
    dek = secrets.token_bytes(32)
    prefix = _header_prefix(kind_b, file_id)
    wrapped = AESGCM(kek).encrypt(wrap_nonce, dek, prefix)
    header = prefix + base_nonce + wrap_nonce + wrapped
    return header, dek, file_id, base_nonce


def _parse_header(f, kek: bytes, expect_kind: str | None):
    head = f.read(6)
    if len(head) < 6 or head[:4] != MAGIC:
        raise IntegrityError("not an encrypted vault file")
    if head[4] != VERSION:
        raise IntegrityError(f"unsupported version {head[4]}")
    kind_len = head[5]
    rest = f.read(kind_len + 16 + 8 + 12 + 48)
    if len(rest) != kind_len + 84:
        raise IntegrityError("truncated header")
    kind_b = rest[:kind_len]
    file_id = rest[kind_len:kind_len + 16]
    base_nonce = rest[kind_len + 16:kind_len + 24]
    wrap_nonce = rest[kind_len + 24:kind_len + 36]
    wrapped = rest[kind_len + 36:]
    prefix = _header_prefix(kind_b, file_id)
    try:
        dek = AESGCM(kek).decrypt(wrap_nonce, wrapped, prefix)
    except InvalidTag:
        raise IntegrityError("wrong key or tampered header") from None
    kind = kind_b.decode("ascii", "replace")
    if expect_kind is not None and not hmac.compare_digest(kind, expect_kind):
        raise IntegrityError(f"file kind mismatch (expected {expect_kind!r}, found {kind!r})")
    return kind, dek, file_id, base_nonce


class EncryptedWriter:
    """Streaming encrypt-to-file. Not shared between threads without the lock."""

    def __init__(self, path: Path, kek: bytes, kind: str,
                 chunk_size: int = CHUNK_SIZE, flush_interval: float = 3.0):
        self.path = Path(path)
        self._f = open(self.path, "xb")  # never overwrite an existing file
        header, dek, self._file_id, self._base = _new_header(kek, kind)
        self._aead = AESGCM(dek)
        self._f.write(header)
        self._f.flush()
        self._idx = 0
        self._buf = bytearray()
        self._chunk = chunk_size
        self._flush_interval = flush_interval
        self._last_emit = time.monotonic()
        self._last_sync = time.monotonic()
        self._lock = threading.Lock()
        self._closed = False
        self.plain_bytes = 0

    def write(self, data: bytes):
        if not data:
            return
        with self._lock:
            if self._closed:
                raise ValueError("writer closed")
            self._buf += data
            self.plain_bytes += len(data)
            while len(self._buf) >= self._chunk:
                piece = bytes(self._buf[:self._chunk])
                del self._buf[:self._chunk]
                self._emit(piece, False)
            # periodic partial flush keeps crash loss small during recording
            if self._buf and time.monotonic() - self._last_emit > self._flush_interval:
                piece = bytes(self._buf)
                self._buf.clear()
                self._emit(piece, False)

    def _emit(self, data: bytes, final: bool):
        idx = self._idx
        self._idx += 1                # advance first: a failed write must never lead to nonce reuse
        ct = self._aead.encrypt(_chunk_nonce(self._base, idx), data,
                                _chunk_aad(self._file_id, idx, final))
        self._f.write(struct.pack(">I", len(ct)))
        self._f.write(ct)
        self._f.flush()
        self._last_emit = time.monotonic()
        if time.monotonic() - self._last_sync > 10:
            os.fsync(self._f.fileno())
            self._last_sync = time.monotonic()

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._emit(bytes(self._buf), True)
            self._buf.clear()
            self._f.flush()
            os.fsync(self._f.fileno())
            self._f.close()
            self._closed = True

    def abort(self):
        """Close without writing the final marker (file will read as truncated)."""
        with self._lock:
            if not self._closed:
                try:
                    self._f.close()
                finally:
                    self._closed = True


class EncryptedReader:
    def __init__(self, path: Path, kek: bytes, expect_kind: str | None = None):
        self.path = Path(path)
        self._kek = kek
        self._expect = expect_kind

    def chunks(self, allow_truncated: bool = False) -> Iterator[bytes]:
        with open(self.path, "rb") as f:
            yield from _iter_chunks(f, self._kek, self._expect, allow_truncated)


def _iter_chunks(f, kek, expect_kind, allow_truncated) -> Iterator[bytes]:
    _kind, dek, file_id, base = _parse_header(f, kek, expect_kind)
    aead = AESGCM(dek)
    idx = 0
    while True:
        lb = f.read(4)
        if not lb:
            if allow_truncated:
                return
            raise IntegrityError("file is truncated (final block missing)")
        if len(lb) < 4:
            if allow_truncated:
                return
            raise IntegrityError("file is truncated")
        (n,) = struct.unpack(">I", lb)
        if n < TAG or n > _MAX_CT:
            if allow_truncated:            # crash recovery: a torn / zero-filled tail ends the file here
                return
            raise IntegrityError("corrupt chunk length")
        ct = f.read(n)
        if len(ct) < n:
            if allow_truncated:
                return
            raise IntegrityError("file is truncated")
        nonce = _chunk_nonce(base, idx)
        try:
            pt = aead.decrypt(nonce, ct, _chunk_aad(file_id, idx, False))
            final = False
        except InvalidTag:
            try:
                pt = aead.decrypt(nonce, ct, _chunk_aad(file_id, idx, True))
                final = True
            except InvalidTag:
                raise IntegrityError(f"authentication failed at block {idx} (file modified or corrupt)") from None
        if pt:
            yield pt
        idx += 1
        if final:
            if f.read(1):
                raise IntegrityError("unexpected data after final block")
            return


# ---------------------------------------------------------------- helpers

def encrypt_bytes(kek: bytes, data: bytes, kind: str) -> bytes:
    header, dek, file_id, base = _new_header(kek, kind)
    aead = AESGCM(dek)
    out = io.BytesIO()
    out.write(header)
    view = memoryview(data)
    n = len(data)
    idx = 0
    pos = 0
    while True:
        piece = view[pos:pos + CHUNK_SIZE].tobytes()
        pos += len(piece)
        final = pos >= n
        ct = aead.encrypt(_chunk_nonce(base, idx), piece, _chunk_aad(file_id, idx, final))
        out.write(struct.pack(">I", len(ct)))
        out.write(ct)
        idx += 1
        if final:
            break
    return out.getvalue()


def decrypt_bytes(kek: bytes, blob: bytes, expect_kind: str | None = None) -> bytes:
    return b"".join(_iter_chunks(io.BytesIO(blob), kek, expect_kind, False))


def write_encrypted_file(path: Path, kek: bytes, data: bytes, kind: str):
    """Atomic: write to a temp file in the same folder, fsync, then replace."""
    path = Path(path)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    blob = encrypt_bytes(kek, data, kind)
    with open(tmp, "xb") as f:
        f.write(blob)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def read_encrypted_file(path: Path, kek: bytes, expect_kind: str | None = None) -> bytes:
    with open(path, "rb") as f:
        return b"".join(_iter_chunks(f, kek, expect_kind, False))


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()
