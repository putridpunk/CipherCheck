"""Best-effort secure deletion of a local file: overwrite it with random bytes, flush
that to disk, then delete it.

This is best-effort, not a guarantee: modern SSDs with wear-levelling, journalling
filesystems, OS-level caching, and filesystem snapshots can all leave a copy of the
original data recoverable regardless of how carefully the file is overwritten in place.
It is still meaningfully better than a plain delete, which leaves the data untouched on
disk until something else happens to reuse that space. Only ever used on the user's own
local file, and only when they ask for it (a GUI button with a confirmation, or a CLI flag
they passed themselves) - CipherCheck never deletes a file on its own.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

CHUNK_SIZE = 1024 * 1024


def secure_delete(path: str | Path) -> None:
    """Overwrite `path` with random bytes, fsync, then remove it. Raises OSError on failure
    (e.g. the file does not exist, or there is no permission to write or remove it); the
    file is left as it was if the overwrite itself fails partway through."""
    path = Path(path)
    size = path.stat().st_size
    with path.open("r+b", buffering=0) as f:
        remaining = size
        while remaining > 0:
            chunk = min(CHUNK_SIZE, remaining)
            f.write(secrets.token_bytes(chunk))
            remaining -= chunk
        f.flush()
        os.fsync(f.fileno())
    path.unlink()
