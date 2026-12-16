"""Local administrator authentication; only salted password hashes are configured."""
import hashlib
import hmac
import os
import re
import secrets
import threading
import time

_attempts: dict[str, list[float]] = {}
_lock = threading.Lock()


def mode() -> str:
    return os.getenv("AUTH_MODE", "local").strip().lower()


def password_hash(password: str) -> str:
    if not 12 <= len(password) <= 256:
        raise ValueError("The admin password must contain 12–256 characters.")
    salt = secrets.token_hex(16)
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1, dklen=64).hex()
    return f"scrypt:{salt}:{digest}"


def configured() -> bool:
    username = os.getenv("LOCAL_ADMIN_USERNAME", "")
    encoded = os.getenv("LOCAL_ADMIN_PASSWORD_HASH", "")
    return bool(re.fullmatch(r"[A-Za-z0-9_.-]{2,60}", username) and re.fullmatch(r"scrypt:[0-9a-f]{32}:[0-9a-f]{128}", encoded))


def credential_version() -> str:
    return hashlib.sha256(os.getenv("LOCAL_ADMIN_PASSWORD_HASH", "").encode()).hexdigest()[:24]


def verify(username: str, password: str) -> bool:
    encoded = os.getenv("LOCAL_ADMIN_PASSWORD_HASH", "")
    if not configured() or len(password) > 256:
        return False
    _, salt, expected = encoded.split(":")
    actual = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1, dklen=64).hex()
    return hmac.compare_digest(actual, expected) and hmac.compare_digest(username.encode(), os.environ["LOCAL_ADMIN_USERNAME"].encode())


def allow_attempt(address: str) -> bool:
    now = time.monotonic()
    with _lock:
        for key in list(_attempts):
            _attempts[key] = [value for value in _attempts[key] if now - value < 300]
            if not _attempts[key]:
                del _attempts[key]
        values = _attempts.setdefault(address, [])
        if len(values) >= 10:
            return False
        values.append(now)
        return True
