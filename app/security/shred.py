"""Secure deletion.

For encrypted vault files the important step is destroying the header (it
holds the wrapped per-file key): without it the remaining bytes are random
noise even to someone holding the master key. The whole file is then
overwritten and removed.

Honest caveat: on SSDs, wear-levelling means the drive may keep old copies of
blocks that software cannot reach. That is exactly why everything is stored
encrypted in the first place - leftover blocks are ciphertext.
"""
from __future__ import annotations

import logging
import os
import secrets
import shutil
from pathlib import Path

log = logging.getLogger(__name__)
_BLOCK = 1 << 20


def shred_file(path: Path, full_overwrite: bool = True) -> bool:
    path = Path(path)
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return True
    try:
        with open(path, "r+b", buffering=0) as f:
            head = min(size, 64 * 1024)
            f.write(secrets.token_bytes(head))
            if full_overwrite and size > head:
                zeros = bytes(_BLOCK)
                remaining = size - head
                while remaining > 0:
                    n = min(remaining, _BLOCK)
                    f.write(zeros[:n])
                    remaining -= n
            f.flush()
            os.fsync(f.fileno())
        victim = path.with_name("." + secrets.token_hex(8))
        os.replace(path, victim)
        victim.unlink()
        return True
    except OSError as e:
        log.error("secure delete failed for %s: %s - falling back to unlink", path.name, e)
        try:
            path.unlink()
        except OSError:
            return False
        return False


def shred_tree(root: Path, full_overwrite: bool = True) -> bool:
    root = Path(root)
    if not root.exists():
        return True
    ok = True
    for dirpath, _dirs, files in os.walk(root, topdown=False):
        for name in files:
            ok &= shred_file(Path(dirpath) / name, full_overwrite)
    try:
        shutil.rmtree(root)
    except OSError as e:
        log.error("could not remove folder %s: %s", root, e)
        ok = False
    return ok


def wipe_dir_contents(folder: Path):
    """Shred everything inside `folder` but keep the folder (used for tmp/)."""
    folder = Path(folder)
    if not folder.exists():
        return
    for child in folder.iterdir():
        if child.is_dir():
            shred_tree(child)
        else:
            shred_file(child)
