"""
PHANTOM-X DNS Analysis & Technology Fingerprinting
DNS record analysis, ASN info, and tech stack detection
"""
import asyncio
import json
import re
import socket
from typing import Dict, List, Optional, Tuple

import aiohttp
from loguru import logger

from core.models import HTTPResponse, SecurityHeader, Severity, Technology


# ─── Technology Fingerprints ──────────────────────────────────────────────────

TECH_SIGNATURES = {
    # Web Frameworks
    "WordPress": {
        "headers": {},
        "body": [r"wp-content/", r"wp-includes/", r"/wp-json/"],
        "cookies": ["wordpress_", "wp-settings"],
        "category": "CMS",
    },
    "Drupal": {
        "headers": {"X-Generator": r"Drupal"},
        "body": [r"Drupal\.settings", r"/sites/default/files/"],
        "cookies": ["SESS"],
        "category": "CMS",
    },
    "Joomla": {
        "body": [r"/components/com_", r"Joomla!"],
        "headers": {},
        "category": "CMS",
    },
    "Django": {
        "headers": {"X-Frame-Options": r"SAMEORIGIN"},
        "body": [r"csrfmiddlewaretoken", r"Django"],
        "cookies": ["csrftoken", "sessionid"],
        "category": "Framework",
    },
    "Laravel": {
        "cookies": ["laravel_session", "XSRF-TOKEN"],
        "body": [r"laravel"],
        "headers": {},
        "category": "Framework",
    },
    "React": {
        "body": [r"__REACT_DEVTOOLS", r"data-reactroot", r"data-reactid", r"_reactFiber"],
        "headers": {},
        "category": "JavaScript Framework",
    },
    "Next.js": {
        "body": [r"__NEXT_DATA__", r"/_next/static/"],
        "headers": {"X-Powered-By": r"Next\.js"},
        "category": "JavaScript Framework",
    },
    "Vue.js": {
        "body": [r"__vue__", r"vue-router", r"data-v-"],
        "headers": {},
        "category": "JavaScript Framework",
    },
    "Angular": {
        "body": [r"ng-version=", r"ng-app", r"angular\.min\.js"],
        "headers": {},
        "category": "JavaScript Framework",
    },
    "jQuery": {
        "body": [r"jquery\.min\.js", r"jquery-\d+\.\d+"],
        "headers": {},
        "category": "JavaScript Library",
    },
    # Web Servers
    "Apache": {
        "headers": {"Server": r"Apache"},
        "body": [],
        "category": "Web Server",
    },
    "Nginx": {
        "headers": {"Server": r"nginx"},
        "body": [],
        "category": "Web Server",
    },
    "IIS": {
        "headers": {"Server": r"Microsoft-IIS", "X-Powered-By": r"ASP\.NET"},
        "body": [],
        "category": "Web Server",
    },
    "Cloudflare": {
        "headers": {"Server": r"cloudflare", "CF-RAY": r".+"},
        "body": [],
        "category": "CDN",
    },
    # Cloud Platforms
    "AWS": {
        "headers": {"Server": r"AmazonS3", "x-amz-": r".+"},
        "body": [r"s3\.amazonaws\.com", r"cloudfront\.net"],
        "category": "Cloud",
    },
    "Vercel": {
        "headers": {"x-vercel-id": r".+", "x-vercel-cache": r".+"},
        "body": [],
        "category": "Cloud",
    },
    "Heroku": {
        "headers": {"Via": r"1\.1 vegur"},
        "body": [],
        "category": "Cloud",
    },
    # Technologies
    "PHP": {
        "headers": {"X-Powered-By": r"PHP/[\d\.]+"},
        "body": [],
        "category": "Language",
    },
    "ASP.NET": {
        "headers": {"X-Powered-By": r"ASP\.NET", "X-AspNet-Version": r".+"},
        "body": [],
        "category": "Framework",
    },
    "Bootstrap": {
        "body": [r"bootstrap\.min\.css", r"bootstrap\.css", r"bootstrapcdn\.com"],
        "headers": {},
        "category": "CSS Framework",
    },
    "Shopify": {
        "body": [r"cdn\.shopify\.com", r"Shopify\."],
        "headers": {},
        "category": "E-Commerce",
    },
    "Wix": {
        "body": [r"wixstatic\.com", r"parastorage\.com"],
        "headers": {},
        "category": "Website Builder",
    },
    "GraphQL": {
        "body": [r"/graphql", r"GraphQL"],
        "headers": {},
        "category": "API",
    },
    "Elasticsearch": {
        "body": [r"\"tagline\" : \"You Know, for Search\""],
        "headers": {},
        "category": "Database",
    },
}

# Security headers to check
SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "present_is_good": True,
        "recommendation": "Add HSTS header with max-age=31536000; includeSubDomains",
        "severity": Severity.HIGH,
    },
    "Content-Security-Policy": {
        "present_is_good": True,
        "recommendation": "Implement a strict Content-Security-Policy",
        "severity": Severity.HIGH,
    },
    "X-Frame-Options": {
        "present_is_good": True,
        "recommendation": "Add X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking",
        "severity": Severity.MEDIUM,
    },
    "X-Content-Type-Options": {
        "present_is_good": True,
        "recommendation": "Add X-Content-Type-Options: nosniff",
        "severity": Severity.LOW,
    },
    "Referrer-Policy": {
        "present_is_good": True,
        "recommendation": "Add Referrer-Policy: strict-origin-when-cross-origin",
        "severity": Severity.LOW,
    },
    "Permissions-Policy": {
        "present_is_good": True,
        "recommendation": "Add Permissions-Policy to restrict browser feature access",
        "severity": Severity.LOW,
    },
    "X-Powered-By": {
        "present_is_good": False,
        "recommendation": "Remove X-Powered-By header to avoid technology disclosure",
        "severity": Severity.INFO,
    },
    "Server": {
        "present_is_good": False,
        "recommendation": "Remove or sanitize Server header to prevent version disclosure",
        "severity": Severity.INFO,
    },
}

# CORS checks
CORS_ISSUES = {
    "wildcard_origin": {
        "header": "Access-Control-Allow-Origin",
        "pattern": r"^\*$",
        "severity": Severity.HIGH,
        "title": "CORS Wildcard Origin",
        "description": "Access-Control-Allow-Origin is set to * allowing any domain",
    },
    "allow_credentials_wildcard": {
        "header": "Access-Control-Allow-Credentials",
        "pattern": r"^true$",
        "severity": Severity.HIGH,
        "title": "CORS Credentials with Wildcard",
    },
}


class TechFingerprinter:
    """Fingerprint technology stack from HTTP responses."""

    def fingerprint(self, response: HTTPResponse) -> List[Technology]:
        """Detect technologies from an HTTP response."""
        detected: List[Technology] = []
        headers_lower = {k.lower(): v for k, v in response.headers.items()}
        body = response.body or ""

        for tech_name, signatures in TECH_SIGNATURES.items():
            evidence: List[str] = []
            confidence = 0.0

            # Check headers
            for header, pattern in (signatures.get("headers") or {}).items():
                header_val = headers_lower.get(header.lower(), "")
                if header_val and re.search(pattern, header_val, re.IGNORECASE):
                    evidence.append(f"Header: {header}: {header_val[:50]}")
                    confidence += 0.5

            # Check body patterns
            for pattern in signatures.get("body") or []:
                if re.search(pattern, body, re.IGNORECASE):
                    evidence.append(f"Body: {pattern}")
                    confidence += 0.3

            # Check cookies
            set_cookie = headers_lower.get("set-cookie", "")
            for cookie_pattern in signatures.get("cookies") or []:
                if cookie_pattern.lower() in set_cookie.lower():
                    evidence.append(f"Cookie: {cookie_pattern}")
                    confidence += 0.4

            if evidence:
                # Try to extract version
                version = self._extract_version(tech_name, response)
                detected.append(
                    Technology(
                        name=tech_name,
                        version=version,
                        category=signatures.get("category", "unknown"),
                        confidence=min(1.0, confidence),
                        evidence=evidence[:3],
                    )
                )

        return detected

    def _extract_version(self, tech_name: str, response: HTTPResponse) -> Optional[str]:
        """Try to extract the version of a technology."""
        patterns = {
            "PHP": r"PHP/([\d\.]+)",
            "ASP.NET": r"ASP\.NET Version:([\d\.]+)",
            "jQuery": r"jquery[/-]([\d\.]+)",
            "Bootstrap": r"bootstrap[/-]([\d\.]+)",
            "Nginx": r"nginx/([\d\.]+)",
            "Apache": r"Apache/([\d\.]+)",
        }
        pattern = patterns.get(tech_name)
        if not pattern:
            return None

        # Check headers and body
        for source in [str(response.headers), response.body or ""]:
            match = re.search(pattern, source, re.IGNORECASE)
            if match:
                return match.group(1)
        return None


class SecurityHeaderAnalyzer:
    """Analyze security headers in HTTP responses."""

    def analyze(self, response: HTTPResponse) -> List[SecurityHeader]:
        """Return security header analysis."""
        results: List[SecurityHeader] = []
        headers_lower = {k.lower(): v for k, v in response.headers.items()}

        for header_name, meta in SECURITY_HEADERS.items():
            header_val = headers_lower.get(header_name.lower())
            present = header_val is not None

            # Determine if this is a good or bad finding
            is_issue = (meta["present_is_good"] and not present) or \
                       (not meta["present_is_good"] and present)

            results.append(
                SecurityHeader(
                    name=header_name,
                    value=header_val,
                    present=present,
                    recommendation=meta["recommendation"],
                    severity=meta["severity"] if is_issue else Severity.INFO,
                )
            )

        return results


class DNSAnalyzer:
    """DNS record analysis and ASN lookup."""

    async def analyze(self, domain: str) -> Dict:
        """Perform comprehensive DNS analysis."""
        records = {}
        loop = asyncio.get_event_loop()

        # A records
        try:
            info = await asyncio.wait_for(loop.getaddrinfo(domain, None), timeout=5)
            records["A"] = list({addr[4][0] for addr in info if addr[0].name == "AF_INET"})
        except Exception:
            records["A"] = []

        # Hostname resolution
        for ip in records.get("A", [])[:2]:
            try:
                hostname = socket.gethostbyaddr(ip)[0]
                records.setdefault("PTR", []).append(f"{ip} -> {hostname}")
            except Exception:
                pass

        return records

    async def get_asn_info(self, ip: str) -> Optional[Dict]:
        """Get ASN information for an IP from ipinfo.io."""
        try:
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=10)
            ) as session:
                async with session.get(f"https://ipinfo.io/{ip}/json") as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        return {
                            "ip": ip,
                            "org": data.get("org"),
                            "country": data.get("country"),
                            "region": data.get("region"),
                            "city": data.get("city"),
                            "asn": data.get("org", "").split()[0] if data.get("org") else None,
                        }
        except Exception:
            pass
        return None
