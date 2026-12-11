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


_REPARSE = 0x400          # FILE_ATTRIBUTE_REPARSE_POINT (symlinks, junctions, mount points)


def _is_link(st) -> bool:
    import stat as _stat
    return _stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _REPARSE)


def shred_file(path: Path, full_overwrite: bool = True) -> bool:
    path = Path(path)
    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return True
    if _is_link(lst) or lst.st_nlink > 1:
        # a planted link / hard link must not turn "delete evidence" into "overwrite some other file"
        log.warning("not overwriting %s (link or hard link) - only removing the name", path.name)
        try:
            path.unlink()
        except OSError:
            try:
                os.rmdir(path)          # a directory junction
            except OSError:
                return False
        return True
    size = lst.st_size
    try:
        with open(path, "r+b", buffering=0) as f:
            st = os.fstat(f.fileno())
            if (st.st_ino, st.st_dev) != (lst.st_ino, lst.st_dev) or st.st_nlink > 1:
                # the path was swapped for a link between the check and the open - do not overwrite
                raise OSError("file changed while being shredded")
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
    try:
        if _is_link(os.lstat(root)):                 # never descend into a junction / symlinked folder
            return shred_file(root, full_overwrite)
    except FileNotFoundError:
        return True
    ok = True
    for dirpath, dirs, files in os.walk(root, topdown=True):
        for d in list(dirs):                          # unlink linked sub-folders instead of walking them
            p = Path(dirpath) / d
            if _is_link(os.lstat(p)):
                dirs.remove(d)
                ok &= shred_file(p, full_overwrite)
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
        if child.is_dir() and not _is_link(os.lstat(child)):
            shred_tree(child)
        else:
            shred_file(child)
