"""
PHANTOM-X Utility Functions
"""
import hashlib
import re
from urllib.parse import urlparse
from typing import Optional


def normalize_url(url: str) -> str:
    """Normalize a URL for consistent comparison."""
    parsed = urlparse(url)
    path = parsed.path.rstrip("/") or "/"
    return f"{parsed.scheme}://{parsed.netloc}{path}"


def is_same_domain(url: str, base_domain: str) -> bool:
    """Check if a URL belongs to the given domain or its subdomains."""
    netloc = urlparse(url).netloc.lower()
    base = base_domain.lower()
    return netloc == base or netloc.endswith(f".{base}")


def url_fingerprint(url: str) -> str:
    """Generate a short fingerprint for a URL."""
    return hashlib.md5(url.encode()).hexdigest()[:8]


def extract_domain(url: str) -> str:
    """Extract domain from URL."""
    return urlparse(url).netloc


def is_valid_url(url: str) -> bool:
    """Basic URL validation."""
    try:
        parsed = urlparse(url)
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False


def clean_url(url: str) -> Optional[str]:
    """Clean and validate a URL."""
    url = url.strip()
    if not url:
        return None
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"
    return url if is_valid_url(url) else None


def severity_emoji(severity: str) -> str:
    return {
        "critical": "🔴",
        "high": "🟠",
        "medium": "🟡",
        "low": "🔵",
        "info": "⚪",
    }.get(severity.lower(), "⚪")
