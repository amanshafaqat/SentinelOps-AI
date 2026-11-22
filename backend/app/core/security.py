"""Cryptographic password hashing, token helpers, and failed-login rate limiting."""

import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict
from typing import Dict, List, Optional, Tuple


SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32


def hash_password(password: str) -> str:
    """Hash a password with a per-user random salt using scrypt."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt digest in constant time."""
    if not password or not stored_hash:
        return False
    try:
        parts = stored_hash.split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
        computed = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
        )
        return hmac.compare_digest(computed, expected)
    except Exception:
        return False


def validate_password_strength(password: str) -> Optional[str]:
    """Validate minimum password complexity rules."""
    if len(password) < 10:
        return "Password must be at least 10 characters long."
    if len(password) > 128:
        return "Password must not exceed 128 characters."
    if not re.search(r"[A-Z]", password):
        return "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return "Password must contain at least one lowercase letter."
    if not re.search(r"[0-9]", password):
        return "Password must contain at least one digit."
    return None


def generate_refresh_token() -> str:
    """Generate a high-entropy opaque refresh token."""
    return secrets.token_urlsafe(48)


def hash_refresh_token(raw_token: str) -> str:
    """Hash an opaque refresh token with SHA-256 before database persistence."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def slugify_org_name(name: str) -> str:
    """Convert an organization name into a normalized URL-safe slug."""
    cleaned = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    return cleaned or "workspace"


class LoginRateLimiter:
    """Thread-safe sliding-window rate limiter for failed authentication attempts."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._failures: Dict[str, List[float]] = defaultdict(list)

    def _prune(self, key: str, now: float) -> List[float]:
        cutoff = now - self.window_seconds
        active = [ts for ts in self._failures.get(key, []) if ts > cutoff]
        if active:
            self._failures[key] = active
        else:
            self._failures.pop(key, None)
        return active

    def check_blocked(self, keys: List[str], max_attempts: Optional[int] = None, window_seconds: Optional[int] = None) -> Tuple[bool, int]:
        """Return (is_blocked, retry_after_seconds) if any key exceeds allowed failures."""
        limit = max_attempts or self.max_attempts
        window = window_seconds or self.window_seconds
        now = time.time()
        with self._lock:
            max_retry = 0
            for key in keys:
                cutoff = now - window
                active = [ts for ts in self._failures.get(key, []) if ts > cutoff]
                if active:
                    self._failures[key] = active
                else:
                    self._failures.pop(key, None)
                if len(active) >= limit:
                    oldest = min(active)
                    retry_after = max(1, int(window - (now - oldest)) + 1)
                    if retry_after > max_retry:
                        max_retry = retry_after
            return (max_retry > 0, max_retry)

    def record_failure(self, keys: List[str]) -> None:
        """Record a failed authentication attempt timestamp for each tracking key."""
        now = time.time()
        with self._lock:
            for key in keys:
                active = self._prune(key, now)
                active.append(now)
                self._failures[key] = active

    def reset(self, keys: List[str]) -> None:
        """Clear failed attempt history on successful authentication."""
        with self._lock:
            for key in keys:
                self._failures.pop(key, None)

    def clear_all(self) -> None:
        """Clear all rate limit buckets (used during test isolation)."""
        with self._lock:
            self._failures.clear()


login_rate_limiter = LoginRateLimiter()
