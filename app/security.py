from __future__ import annotations
import hashlib, hmac, secrets
from urllib.parse import urlparse, urlunparse

def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 210_000).hex()
    return f"pbkdf2_sha256${salt}${digest}"

def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, salt, expected = encoded.split("$", 2)
        if algorithm != "pbkdf2_sha256" or not salt:
            return False
        actual = hash_password(password, salt).split("$", 2)[2]
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False

def normalize_target(raw: str) -> str:
    value = raw.strip()
    if not value.startswith(("http://", "https://")):
        value = "https://" + value
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Invalid HTTP/HTTPS target")
    if parsed.username or parsed.password:
        raise ValueError("Embedded URL credentials are not allowed")
    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        raise ValueError("Invalid target port")
    cleaned = parsed._replace(fragment="", params="", query="")
    path = cleaned.path.rstrip("/")
    cleaned = cleaned._replace(path=path)
    return urlunparse(cleaned).rstrip("/")

def same_scope(url: str, hostname: str) -> bool:
    p = urlparse(url)
    if p.scheme not in {"http", "https"} or not p.hostname or p.username or p.password:
        return False
    return p.hostname.lower().rstrip(".") == hostname.lower().rstrip(".")


_COOKIE_ATTRIBUTES = frozenset({
    "secure", "httponly", "samesite", "path", "domain", "expires", "max-age", "partitioned",
})
_COOKIE_EVIDENCE_PREFIX = "Set-Cookie attributes: "


def cookie_attributes(header: str) -> frozenset[str]:
    attributes = (part.partition("=")[0].strip().lower() for part in header.split(";")[1:])
    return frozenset(attributes) & _COOKIE_ATTRIBUTES


def cookie_evidence(attributes: frozenset[str]) -> str:
    return _COOKIE_EVIDENCE_PREFIX + (", ".join(sorted(attributes)) or "none")


def visible_finding_evidence(finding) -> str:
    evidence = finding.evidence
    if finding.category != "Session" or not finding.title.startswith("Cookie missing ") or not evidence:
        return evidence
    if evidence == _COOKIE_EVIDENCE_PREFIX + "none":
        return evidence
    if evidence.startswith(_COOKIE_EVIDENCE_PREFIX):
        attributes = frozenset(evidence.removeprefix(_COOKIE_EVIDENCE_PREFIX).split(", "))
        if attributes <= _COOKIE_ATTRIBUTES:
            return cookie_evidence(attributes)
    return cookie_evidence(cookie_attributes(evidence))
