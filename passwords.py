"""Password hashing compatible with shadNet's Database::HashPassword.

The server (src/database.cpp) does NOT use PBKDF2.  It builds an initial
buffer of utf8(password) || salt and then applies plain SHA-256 to the
*digest* 100_000 times:

    h = utf8(password) + salt
    repeat 100000: h = SHA256(h)

The salt therefore only participates in the first round.  This is weaker
than PBKDF2, but it is what the server stores and what the game client
authenticates against, so the website must reproduce it exactly -- any
deviation would write a hash the game could not log in with.

Verified byte-for-byte against a server-created account, including a
non-ASCII password.
"""

import hashlib
import hmac
import os

ITERATIONS = 100000
SALT_BYTES = 64


def hash_password(password: str, salt: bytes, iterations: int = ITERATIONS) -> bytes:
    if not password or not salt:
        raise ValueError("password and salt are both required")
    h = password.encode("utf-8") + salt
    for _ in range(iterations):
        h = hashlib.sha256(h).digest()
    return h


def generate_salt(nbytes: int = SALT_BYTES) -> bytes:
    """Fresh salt from the OS CSPRNG.

    The server seeds salts from QRandomGenerator::global(), which is not a
    cryptographic generator.  Nothing reads the salt except HashPassword, so
    using os.urandom here is strictly an improvement and stays compatible.
    """
    return os.urandom(nbytes)


def verify_password(password: str, salt: bytes, expected_hash: bytes) -> bool:
    if not password or not salt or not expected_hash:
        return False
    try:
        candidate = hash_password(password, salt)
    except ValueError:
        return False
    return hmac.compare_digest(candidate, expected_hash)
