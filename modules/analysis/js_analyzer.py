"""
PHANTOM-X JavaScript Intelligence Module
Deep analysis of JavaScript files for secrets, endpoints, and misconfigurations
"""
import asyncio
import re
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

import aiohttp
from loguru import logger

from config.settings import config
from core.models import JSFinding, Severity


# ─── Sensitive Pattern Definitions ────────────────────────────────────────────

JS_INTELLIGENCE_PATTERNS: Dict[str, List[Tuple[str, Severity, str]]] = {
    "AWS Access Key": [
        (r"AKIA[0-9A-Z]{16}", Severity.CRITICAL, "AWS access key ID detected"),
    ],
    "AWS Secret Key": [
        (r"""aws[_-]?(?:secret|access)[_-]?key\s*[:=]\s*['"`]([A-Za-z0-9/+=]{40})['"`]""", Severity.CRITICAL, "AWS secret access key"),
    ],
    "Firebase Config": [
        (r"""apiKey\s*:\s*['"`](AIza[0-9A-Za-z\-_]{35})['"`]""", Severity.HIGH, "Firebase API key"),
        (r"""firebaseConfig\s*=\s*\{[^}]+\}""", Severity.MEDIUM, "Firebase configuration block"),
        (r"""storageBucket\s*:\s*['"`]([^'"`]+\.appspot\.com)['"`]""", Severity.MEDIUM, "Firebase storage bucket"),
    ],
    "JWT Token": [
        (r"eyJ[A-Za-z0-9_-]{2,}\.eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}", Severity.HIGH, "JWT token hardcoded in JS"),
    ],
    "API Key Generic": [
        (r"""(?:api[_-]?key|x-api-key|apikey)\s*[:=]\s*['"`]([A-Za-z0-9_\-]{20,60})['"`]""", Severity.HIGH, "Generic API key"),
    ],
    "Google OAuth": [
        (r"""[0-9]{12}-[a-z0-9]{32}\.apps\.googleusercontent\.com""", Severity.HIGH, "Google OAuth client ID"),
    ],
    "Stripe Key": [
        (r"""(?:pk|sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}""", Severity.CRITICAL, "Stripe API key"),
    ],
    "Stripe Secret": [
        (r"""sk_live_[A-Za-z0-9]{24}""", Severity.CRITICAL, "Stripe live secret key"),
    ],
    "SendGrid Key": [
        (r"""SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}""", Severity.HIGH, "SendGrid API key"),
    ],
    "Twilio Key": [
        (r"""AC[a-z0-9]{32}""", Severity.HIGH, "Twilio Account SID"),
    ],
    "GitHub Token": [
        (r"""ghp_[A-Za-z0-9]{36}""", Severity.CRITICAL, "GitHub personal access token"),
        (r"""github[_-]?token\s*[:=]\s*['"`]([A-Za-z0-9_]{35,40})['"`]""", Severity.HIGH, "GitHub token variable"),
    ],
    "Slack Token": [
        (r"""xox[baprs]-[A-Za-z0-9-]+""", Severity.HIGH, "Slack token"),
    ],
    "Private Key": [
        (r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", Severity.CRITICAL, "Private key material"),
    ],
    "Password in Code": [
        (r"""(?:password|passwd|secret|credentials)\s*[:=]\s*['"`]([^'"`\s]{8,})['"`]""", Severity.HIGH, "Hardcoded password/secret"),
    ],
    "Database Connection": [
        (r"""(?:mongodb|mysql|postgres|redis|amqp)://[^'"`\s]+""", Severity.CRITICAL, "Database connection string"),
    ],
    "S3 Bucket": [
        (r"""(?:[a-z0-9.-]+)\.s3(?:-[a-z0-9-]+)?\.amazonaws\.com""", Severity.MEDIUM, "S3 bucket reference"),
        (r"""s3://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])""", Severity.MEDIUM, "S3 bucket reference"),
    ],
    "GCS Bucket": [
        (r"""storage\.googleapis\.com/([a-z0-9-_]+)""", Severity.MEDIUM, "Google Cloud Storage bucket"),
    ],
    "Azure Blob": [
        (r"""([a-z0-9]+)\.blob\.core\.windows\.net""", Severity.MEDIUM, "Azure Blob Storage reference"),
    ],
    "GraphQL Endpoint": [
        (r"""/graphql(?:[/?]|['"`])""", Severity.INFO, "GraphQL endpoint"),
        (r"""(?:graphql|gql)[_-]?(?:url|endpoint|uri)\s*[:=]\s*['"`]([^'"`]+)['"`]""", Severity.INFO, "GraphQL endpoint variable"),
    ],
    "Internal IP": [
        (r"""(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})""",
         Severity.MEDIUM, "Internal IP address reference"),
    ],
    "Debug Mode": [
        (r"""(?:debug|DEBUG)\s*[:=]\s*(?:true|True|1|yes)""", Severity.LOW, "Debug mode enabled"),
    ],
    "Sourcemap": [
        (r"""//# sourceMappingURL=(.+\.map)""", Severity.LOW, "Source map reference (code exposure risk)"),
    ],
}


class JSAnalyzer:
    """
    Deep JavaScript file analysis engine.

    Features:
    - Secret extraction (API keys, tokens, passwords)
    - Endpoint discovery
    - Cloud storage references
    - Firebase/GCP/AWS configuration detection
    - GraphQL introspection
    - Source map detection
    """

    def __init__(self, base_url: str):
        self.base_url = base_url
        self.base_domain = urlparse(base_url).netloc

    async def analyze_js_files(self, js_urls: List[str]) -> List[JSFinding]:
        """Download and analyze multiple JS files concurrently."""
        if not js_urls:
            return []

        semaphore = asyncio.Semaphore(10)
        all_findings: List[JSFinding] = []

        async def analyze_one(url: str) -> List[JSFinding]:
            async with semaphore:
                content = await self._fetch_js(url)
                if content:
                    return self._analyze_content(content, url)
                return []

        tasks = [analyze_one(url) for url in js_urls[:200]]  # limit to 200 JS files
        results = await asyncio.gather(*tasks, return_exceptions=True)

        for result in results:
            if isinstance(result, list):
                all_findings.extend(result)

        # Deduplicate findings
        seen: Set[str] = set()
        unique: List[JSFinding] = []
        for finding in all_findings:
            key = f"{finding.finding_type}:{finding.value[:50]}"
            if key not in seen:
                seen.add(key)
                unique.append(finding)

        logger.info(f"JS analysis: {len(js_urls)} files, {len(unique)} unique findings")
        return unique

    def analyze_inline(self, js_content: str, source_url: str) -> List[JSFinding]:
        """Analyze inline JavaScript content."""
        return self._analyze_content(js_content, source_url)

    def _analyze_content(self, content: str, source_url: str) -> List[JSFinding]:
        """Scan JS content for sensitive patterns."""
        findings: List[JSFinding] = []

        for finding_type, patterns in JS_INTELLIGENCE_PATTERNS.items():
            for pattern, severity, description in patterns:
                for match in re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE):
                    value = match.group(0)
                    if len(value) > 500:
                        value = value[:500] + "..."

                    # Extract context (surrounding lines)
                    start = max(0, match.start() - 80)
                    end = min(len(content), match.end() + 80)
                    context = content[start:end].replace("\n", " ").strip()
                    if len(context) > 200:
                        context = context[:200] + "..."

                    # Calculate approximate line number
                    line_num = content[:match.start()].count("\n") + 1

                    findings.append(JSFinding(
                        url=source_url,
                        finding_type=finding_type,
                        value=self._redact(value, finding_type),
                        context=context,
                        severity=severity,
                        source_file=source_url,
                        line_number=line_num,
                    ))

        return findings

    def _redact(self, value: str, finding_type: str) -> str:
        """Partially redact sensitive values for reporting."""
        sensitive_types = {
            "AWS Secret Key", "Private Key", "Password in Code",
            "Database Connection", "Stripe Secret", "GitHub Token",
        }
        if finding_type in sensitive_types and len(value) > 8:
            show = 4
            return value[:show] + "..." + value[-4:] + f" [REDACTED-{len(value)}chars]"
        return value

    async def _fetch_js(self, url: str) -> Optional[str]:
        """Download a JavaScript file."""
        try:
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=15),
                connector=aiohttp.TCPConnector(ssl=False),
                headers={"User-Agent": config.get("general", "user_agent")},
            ) as session:
                async with session.get(url) as resp:
                    if resp.status == 200:
                        content_type = resp.headers.get("content-type", "")
                        if "javascript" in content_type or url.endswith(".js") or "script" in content_type:
                            return await resp.text(errors="ignore")
        except Exception as e:
            logger.debug(f"Failed to fetch JS {url}: {e}")
        return None

    async def check_graphql_introspection(self, endpoint: str) -> Optional[JSFinding]:
        """Check if GraphQL introspection is enabled (information disclosure)."""
        introspection_query = '{"query":"{__schema{types{name}}}"}'
        try:
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=10),
                connector=aiohttp.TCPConnector(ssl=False),
            ) as session:
                async with session.post(
                    endpoint,
                    data=introspection_query,
                    headers={"Content-Type": "application/json"},
                ) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        if "__schema" in text or "types" in text:
                            return JSFinding(
                                url=endpoint,
                                finding_type="GraphQL Introspection Enabled",
                                value=endpoint,
                                context="GraphQL introspection returns schema information",
                                severity=Severity.MEDIUM,
                                source_file=endpoint,
                            )
        except Exception:
            pass
        return None
