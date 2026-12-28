"""Encrypts the test account sessions kept on your computer.

Session cookies and tokens are the keys to your own accounts, so they are never written to
the database in the clear. They are sealed with a key held in one file in the S4nt3t home
folder, readable only by you.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from .db import home


class VaultError(RuntimeError):
    """A saved session could not be unsealed, usually because the key changed."""


def _key_path() -> Path:
    return home() / "accounts.key"


def _cipher() -> Fernet:
    path = _key_path()
    if not path.exists():
        path.write_bytes(Fernet.generate_key())
        path.chmod(0o600)
    return Fernet(path.read_bytes())


def seal(data: dict[str, Any]) -> bytes:
    """Turn an account's secrets into a sealed blob for the database."""
    return _cipher().encrypt(json.dumps(data).encode())


def unseal(blob: bytes) -> dict[str, Any]:
    """Open a sealed blob. Raises VaultError if the key no longer fits."""
    try:
        return json.loads(_cipher().decrypt(bytes(blob)).decode())
    except (InvalidToken, ValueError) as exc:
        raise VaultError(
            "A saved account session could not be unsealed. Its key may have changed; "
            "remove the account and add it again."
        ) from exc
