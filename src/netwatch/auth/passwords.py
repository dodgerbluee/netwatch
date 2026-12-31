"""Password hashing (argon2id).

Wraps argon2-cffi so the rest of the code never sees the underlying lib.
Parameters tuned for ~250ms on a small home server CPU; tweak if you run
on a Pi Zero. Argon2id automatically salts and stores all parameters in
the hash string, so future rotations don't break existing logins.
"""

from __future__ import annotations

from functools import lru_cache

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

MIN_LENGTH = 10
MAX_LENGTH = 1024

# memory_cost in KiB, time_cost in iterations, parallelism in threads.
# Defaults are RFC 9106 "second recommended option" sized down a touch for
# home hardware.
_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=64 * 1024,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)


def hash_password(plaintext: str) -> str:
    """Return an argon2id hash string ready to store in the DB."""

    if len(plaintext) < MIN_LENGTH:
        raise ValueError(f"Use a password of at least {MIN_LENGTH} characters.")
    if len(plaintext) > MAX_LENGTH:
        raise ValueError(f"Use a password of at most {MAX_LENGTH} characters.")
    return _hasher.hash(plaintext)


def rehash(plaintext: str) -> str:
    """Hash a password that already signs someone in, whatever its length."""
    return _hasher.hash(plaintext)


def waste_time(plaintext: str) -> None:
    """Take as long as a real check, so timing does not reveal which names exist."""
    verify_password(plaintext, _decoy())


@lru_cache(maxsize=1)
def _decoy() -> str:
    return _hasher.hash("no account has this password")


def verify_password(plaintext: str, stored_hash: str) -> bool:
    """Constant-time verify. Returns False on mismatch or empty hash."""

    if not stored_hash:
        return False
    try:
        return _hasher.verify(stored_hash, plaintext)
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(stored_hash: str) -> bool:
    """True if the stored hash uses weaker params than current defaults.

    Useful when bumping cost parameters — we can transparently re-hash on
    next successful login.
    """

    if not stored_hash:
        return False
    return _hasher.check_needs_rehash(stored_hash)
