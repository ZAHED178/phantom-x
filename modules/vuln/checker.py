"""
PHANTOM-X Vulnerability Assessment Engine
Custom security checks + nuclei/nikto integration
"""
import asyncio
import json
import re
import subprocess
import tempfile
from typing import Dict, List, Optional, Set
from urllib.parse import urlparse, urljoin

import aiohttp
from loguru import logger

from config.settings import config
from core.models import (
    Endpoint, HTTPResponse, SecurityHeader,
    Severity, Technology, Vulnerability
)


class VulnChecker:
    """
    Custom vulnerability checks for common web security issues.
    """

    def __init__(self, base_url: str):
        self.base_url = base_url
        self.base_domain = urlparse(base_url).netloc
        self._findings: List[Vulnerability] = []

    async def run_all_checks(
        self,
        endpoints: List[Endpoint],
        http_responses: Dict[str, HTTPResponse],
        technologies: List[Technology],
    ) -> List[Vulnerability]:
        """Run all custom vulnerability checks."""
        tasks = [
            self._check_security_headers(http_responses),
            self._check_cors(http_responses),
            self._check_exposed_panels(endpoints),
            self._check_directory_listing(endpoints),
            self._check_backup_files(),
            self._check_debug_endpoints(endpoints),
            self._check_api_docs(endpoints),
            self._check_graphql(endpoints),
            self._check_cloud_storage(endpoints),
            self._check_clickjacking(http_responses),
            self._check_mixed_content(http_responses),
            self._check_server_errors(http_responses),
        ]

        results = await asyncio.gather(*tasks, return_exceptions=True)
        for result in results:
            if isinstance(result, list):
                self._findings.extend(result)
            elif isinstance(result, Exception):
                logger.debug(f"Check error: {result}")

        # Deduplicate
        seen: Set[str] = set()
        unique: List[Vulnerability] = []
        for v in self._findings:
            key = f"{v.title}:{v.url}"
            if key not in seen:
                seen.add(key)
                unique.append(v)

        logger.info(f"Custom checks: {len(unique)} vulnerabilities found")
        return unique

    async def _check_security_headers(self, responses: Dict[str, HTTPResponse]) -> List[Vulnerability]:
        """Check for missing or misconfigured security headers."""
        vulns: List[Vulnerability] = []

        for url, response in list(responses.items())[:10]:
            headers = {k.lower(): v for k, v in response.headers.items()}

            # Missing HSTS
            if not headers.get("strict-transport-security") and url.startswith("https://"):
                vulns.append(Vulnerability(
                    title="Missing HTTP Strict Transport Security (HSTS)",
                    description="The HSTS header is not set. This allows downgrade attacks.",
                    severity=Severity.MEDIUM,
                    url=url,
                    evidence="Strict-Transport-Security header not present",
                    remediation="Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
                    tags=["headers", "transport-security"],
                    source="custom",
                ))

            # Missing CSP
            if not headers.get("content-security-policy"):
                vulns.append(Vulnerability(
                    title="Missing Content-Security-Policy Header",
                    description="No CSP header found. This increases XSS risk.",
                    severity=Severity.MEDIUM,
                    url=url,
                    evidence="Content-Security-Policy header not present",
                    remediation="Implement a strict Content-Security-Policy header",
                    tags=["headers", "csp", "xss"],
                    source="custom",
                ))

            # Missing X-Frame-Options (clickjacking)
            if not headers.get("x-frame-options") and not headers.get("content-security-policy"):
                vulns.append(Vulnerability(
                    title="Clickjacking Vulnerability (Missing X-Frame-Options)",
                    description="The page can be embedded in iframes on external sites.",
                    severity=Severity.MEDIUM,
                    url=url,
                    evidence="X-Frame-Options header not present",
                    remediation="Add: X-Frame-Options: DENY or X-Frame-Options: SAMEORIGIN",
                    tags=["headers", "clickjacking"],
                    source="custom",
                ))

            # X-Powered-By disclosure
            if headers.get("x-powered-by"):
                vulns.append(Vulnerability(
                    title="Technology Disclosure via X-Powered-By Header",
                    description=f"Server discloses technology stack: {headers['x-powered-by']}",
                    severity=Severity.LOW,
                    url=url,
                    evidence=f"X-Powered-By: {headers['x-powered-by']}",
                    remediation="Remove or sanitize the X-Powered-By response header",
                    tags=["headers", "disclosure"],
                    source="custom",
                ))

        return vulns

    async def _check_cors(self, responses: Dict[str, HTTPResponse]) -> List[Vulnerability]:
        """Check for CORS misconfiguration."""
        vulns: List[Vulnerability] = []

        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=10),
            connector=aiohttp.TCPConnector(ssl=False),
        ) as session:
            test_urls = list(responses.keys())[:5]
            for url in test_urls:
                try:
                    # Test with arbitrary origin
                    async with session.options(
                        url,
                        headers={
                            "Origin": "https://evil.com",
                            "Access-Control-Request-Method": "GET",
                        },
                    ) as resp:
                        acao = resp.headers.get("Access-Control-Allow-Origin", "")
                        acac = resp.headers.get("Access-Control-Allow-Credentials", "")

                        if acao == "*":
                            vulns.append(Vulnerability(
                                title="CORS Wildcard Origin (*)",
                                description="Access-Control-Allow-Origin is set to *, allowing any domain to make cross-origin requests.",
                                severity=Severity.HIGH,
                                url=url,
                                evidence=f"Access-Control-Allow-Origin: {acao}",
                                remediation="Restrict CORS to specific trusted origins",
                                tags=["cors", "misconfiguration"],
                                source="custom",
                            ))
                        elif acao == "https://evil.com":
                            severity = Severity.CRITICAL if acac.lower() == "true" else Severity.HIGH
                            vulns.append(Vulnerability(
                                title="CORS Arbitrary Origin Reflection",
                                description="The server reflects the supplied Origin header, allowing any domain cross-origin access.",
                                severity=severity,
                                cvss_score=8.0 if severity == Severity.CRITICAL else 6.0,
                                url=url,
                                evidence=f"Sent Origin: https://evil.com, received: {acao}",
                                remediation="Validate Origin against a whitelist of allowed domains",
                                tags=["cors", "misconfiguration"],
                                source="custom",
                            ))

                except Exception:
                    pass

        return vulns

    async def _check_exposed_panels(self, endpoints: List[Endpoint]) -> List[Vulnerability]:
        """Check for exposed admin panels and management interfaces."""
        admin_paths = [
            "/admin", "/admin/", "/administrator", "/wp-admin", "/wp-admin/",
            "/phpmyadmin", "/pma", "/db", "/panel", "/cpanel", "/dashboard",
            "/management", "/manager", "/cms", "/backend", "/login",
            "/admin/login", "/user/login", "/_admin", "/admin123",
            "/jenkins", "/grafana", "/kibana", "/prometheus", "/consul",
            "/vault", "/sonarqube", "/jira", "/confluence",
        ]

        vulns: List[Vulnerability] = []
        semaphore = asyncio.Semaphore(20)

        async def check_path(path: str):
            async with semaphore:
                url = urljoin(self.base_url, path)
                async with aiohttp.ClientSession(
                    timeout=aiohttp.ClientTimeout(total=8),
                    connector=aiohttp.TCPConnector(ssl=False),
                ) as session:
                    try:
                        async with session.get(url, allow_redirects=True) as resp:
                            if resp.status in [200, 401, 403]:
                                text = await resp.text()
                                if any(kw in text.lower() for kw in ["login", "admin", "password", "username", "dashboard"]):
                                    return Vulnerability(
                                        title=f"Exposed Admin Panel: {path}",
                                        description=f"An administrative interface was found at {url}",
                                        severity=Severity.HIGH if resp.status == 200 else Severity.MEDIUM,
                                        url=url,
                                        evidence=f"HTTP {resp.status} response with admin-like content",
                                        remediation="Restrict admin panel access by IP or require VPN",
                                        tags=["admin-panel", "exposure"],
                                        source="custom",
                                    )
                    except Exception:
                        pass
            return None

        tasks = [check_path(p) for p in admin_paths]
        results = await asyncio.gather(*tasks)
        vulns = [v for v in results if v is not None]
        return vulns

    async def _check_directory_listing(self, endpoints: List[Endpoint]) -> List[Vulnerability]:
        """Check for enabled directory listing."""
        vulns: List[Vulnerability] = []
        dirs_to_check = ["/images/", "/uploads/", "/files/", "/backup/",
                         "/assets/", "/static/", "/media/", "/data/"]

        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=8),
            connector=aiohttp.TCPConnector(ssl=False),
        ) as session:
            for path in dirs_to_check:
                url = urljoin(self.base_url, path)
                try:
                    async with session.get(url) as resp:
                        if resp.status == 200:
                            text = await resp.text()
                            if any(indicator in text for indicator in [
                                "Index of /", "Directory listing",
                                "Parent Directory", "[DIR]", "[   ]",
                            ]):
                                vulns.append(Vulnerability(
                                    title=f"Directory Listing Enabled: {path}",
                                    description=f"Directory listing is enabled at {url}",
                                    severity=Severity.MEDIUM,
                                    url=url,
                                    evidence="Directory listing indicators found in response",
                                    remediation="Disable directory listing in web server configuration",
                                    tags=["directory-listing", "exposure"],
                                    source="custom",
                                ))
                except Exception:
                    pass
        return vulns

    async def _check_backup_files(self) -> List[Vulnerability]:
        """Check for exposed backup and sensitive files."""
        sensitive_files = [
            "/.git/HEAD", "/.git/config", "/.env", "/.env.local",
            "/.env.production", "/config.php", "/config.php.bak",
            "/wp-config.php.bak", "/database.yml", "/.DS_Store",
            "/web.config.bak", "/web.config.old", "/phpinfo.php",
            "/info.php", "/test.php", "/debug.php",
            "/backup.sql", "/dump.sql", "/database.sql",
            "/composer.json", "/package.json",
            "/.htpasswd", "/.htaccess",
            "/id_rsa", "/id_rsa.pub",
            "/server-status", "/server-info",
        ]

        vulns: List[Vulnerability] = []
        semaphore = asyncio.Semaphore(20)

        async def check_file(path: str):
            async with semaphore:
                url = urljoin(self.base_url, path)
                async with aiohttp.ClientSession(
                    timeout=aiohttp.ClientTimeout(total=6),
                    connector=aiohttp.TCPConnector(ssl=False),
                ) as session:
                    try:
                        async with session.get(url) as resp:
                            if resp.status == 200:
                                text = await resp.text()
                                if len(text) > 0:
                                    sev = Severity.CRITICAL if path in ["/.env", "/.git/config", "/id_rsa"] else Severity.HIGH
                                    return Vulnerability(
                                        title=f"Sensitive File Exposed: {path}",
                                        description=f"A sensitive file is publicly accessible at {url}",
                                        severity=sev,
                                        url=url,
                                        evidence=f"HTTP 200, {len(text)} bytes",
                                        remediation=f"Block access to {path} in web server configuration",
                                        tags=["exposed-file", "sensitive-data"],
                                        source="custom",
                                    )
                    except Exception:
                        pass
            return None

        tasks = [check_file(p) for p in sensitive_files]
        results = await asyncio.gather(*tasks)
        return [v for v in results if v is not None]

    async def _check_debug_endpoints(self, endpoints: List[Endpoint]) -> List[Vulnerability]:
        """Check for exposed debug/diagnostic endpoints."""
        debug_paths = [
            "/actuator", "/actuator/env", "/actuator/health",
            "/actuator/info", "/actuator/mappings", "/actuator/beans",
            "/debug", "/debug/vars", "/metrics", "/__debug__/",
            "/_profiler", "/profiler", "/telescope", "/horizon",
            "/__clockwork/", "/clockwork/", "/api/debug",
        ]

        vulns: List[Vulnerability] = []
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=8),
            connector=aiohttp.TCPConnector(ssl=False),
        ) as session:
            semaphore = asyncio.Semaphore(10)

            async def check_debug(path: str):
                async with semaphore:
                    url = urljoin(self.base_url, path)
                    try:
                        async with session.get(url) as resp:
                            if resp.status == 200:
                                text = await resp.text()
                                if len(text) > 50:
                                    return Vulnerability(
                                        title=f"Debug/Actuator Endpoint Exposed: {path}",
                                        description=f"A debug or actuator endpoint is accessible at {url}",
                                        severity=Severity.HIGH,
                                        url=url,
                                        evidence=f"HTTP 200, {len(text)} bytes returned",
                                        remediation="Disable or restrict debug/actuator endpoints in production",
                                        tags=["debug", "actuator", "exposure"],
                                        source="custom",
                                    )
                    except Exception:
                        pass
                return None

            tasks = [check_debug(p) for p in debug_paths]
            results = await asyncio.gather(*tasks)
            vulns = [v for v in results if v is not None]

        return vulns

    async def _check_api_docs(self, endpoints: List[Endpoint]) -> List[Vulnerability]:
        """Check for exposed API documentation."""
        api_doc_paths = [
            "/swagger-ui.html", "/swagger-ui/", "/swagger.json",
            "/swagger.yaml", "/api-docs", "/api-docs/", "/openapi.json",
            "/openapi.yaml", "/docs", "/redoc", "/api/swagger.json",
            "/v1/swagger.json", "/v2/swagger.json", "/v3/swagger.json",
        ]

        vulns: List[Vulnerability] = []
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=8),
            connector=aiohttp.TCPConnector(ssl=False),
        ) as session:
            for path in api_doc_paths:
                url = urljoin(self.base_url, path)
                try:
                    async with session.get(url) as resp:
                        if resp.status == 200:
                            text = await resp.text()
                            if any(kw in text for kw in ["swagger", "openapi", "paths", "definitions", "Swagger UI"]):
                                vulns.append(Vulnerability(
                                    title=f"API Documentation Exposed: {path}",
                                    description=f"API documentation is publicly accessible at {url}",
                                    severity=Severity.MEDIUM,
                                    url=url,
                                    evidence="API documentation indicators found in response",
                                    remediation="Restrict API documentation to authenticated users or internal networks",
                                    tags=["api-docs", "swagger", "exposure"],
                                    source="custom",
                                ))
                except Exception:
                    pass
        return vulns

    async def _check_graphql(self, endpoints: List[Endpoint]) -> List[Vulnerability]:
        """Check GraphQL endpoints for introspection."""
        from modules.analysis.js_analyzer import JSAnalyzer
        vulns: List[Vulnerability] = []
        graphql_paths = ["/graphql", "/graphql/", "/api/graphql", "/query"]

        for path in graphql_paths:
            url = urljoin(self.base_url, path)
            analyzer = JSAnalyzer(self.base_url)
            finding = await analyzer.check_graphql_introspection(url)
            if finding:
                vulns.append(Vulnerability(
                    title="GraphQL Introspection Enabled",
                    description="GraphQL introspection is enabled, allowing schema enumeration.",
                    severity=Severity.MEDIUM,
                    url=url,
                    evidence=finding.context,
                    remediation="Disable GraphQL introspection in production environments",
                    tags=["graphql", "introspection", "api"],
                    source="custom",
                ))
        return vulns

    async def _check_cloud_storage(self, endpoints: List[Endpoint]) -> List[Vulnerability]:
        """Check for publicly accessible cloud storage."""
        vulns: List[Vulnerability] = []
        # Extract bucket references from endpoints
        bucket_pattern = re.compile(
            r"(?:([a-z0-9-]+)\.s3(?:-[a-z0-9-]+)?\.amazonaws\.com|"
            r"storage\.googleapis\.com/([a-z0-9-_]+)|"
            r"([a-z0-9-]+)\.blob\.core\.windows\.net)",
            re.IGNORECASE,
        )

        seen_buckets: Set[str] = set()
        for endpoint in endpoints:
            for match in bucket_pattern.finditer(endpoint.url):
                bucket_url = match.group(0)
                if bucket_url not in seen_buckets:
                    seen_buckets.add(bucket_url)
                    # Try to access bucket listing
                    full_url = f"https://{bucket_url}" if not bucket_url.startswith("http") else bucket_url
                    async with aiohttp.ClientSession(
                        timeout=aiohttp.ClientTimeout(total=8),
                        connector=aiohttp.TCPConnector(ssl=False),
                    ) as session:
                        try:
                            async with session.get(full_url) as resp:
                                if resp.status == 200:
                                    text = await resp.text()
                                    if any(kw in text for kw in ["ListBucketResult", "Contents", "Key"]):
                                        vulns.append(Vulnerability(
                                            title="Public Cloud Storage Bucket",
                                            description=f"Cloud storage bucket is publicly accessible: {bucket_url}",
                                            severity=Severity.HIGH,
                                            url=full_url,
                                            evidence="Bucket listing or contents returned without authentication",
                                            remediation="Set bucket/blob ACLs to private. Review IAM policies.",
                                            tags=["cloud-storage", "s3", "misconfiguration"],
                                            source="custom",
                                        ))
                        except Exception:
                            pass

        return vulns

    async def _check_clickjacking(self, responses: Dict[str, HTTPResponse]) -> List[Vulnerability]:
        """Additional clickjacking checks."""
        return []  # Covered in header checks

    async def _check_mixed_content(self, responses: Dict[str, HTTPResponse]) -> List[Vulnerability]:
        """Check for mixed content (HTTP resources on HTTPS pages)."""
        vulns: List[Vulnerability] = []
        for url, resp in list(responses.items())[:5]:
            if url.startswith("https://") and resp.body:
                mixed = re.findall(r"""src\s*=\s*['"]http://[^'"]+['"]""", resp.body)
                if mixed:
                    vulns.append(Vulnerability(
                        title="Mixed Content (HTTP on HTTPS page)",
                        description=f"HTTPS page loads {len(mixed)} resource(s) over HTTP",
                        severity=Severity.LOW,
                        url=url,
                        evidence=f"Example: {mixed[0][:100]}",
                        remediation="Update all resource URLs to use HTTPS",
                        tags=["mixed-content", "https"],
                        source="custom",
                    ))
        return vulns

    async def _check_server_errors(self, responses: Dict[str, HTTPResponse]) -> List[Vulnerability]:
        """Detect error pages that expose stack traces or debug info."""
        vulns: List[Vulnerability] = []
        error_patterns = [
            r"Traceback \(most recent call last\)",
            r"at \w+\([\w./]+:\d+:\d+\)",  # JS stack trace
            r"<b>Fatal error</b>",
            r"Warning: .*? in .* on line",
            r"java\.lang\.\w+Exception",
            r"Microsoft OLE DB",
            r"You have an error in your SQL syntax",
            r"ORA-[0-9]{5}",
            r"ODBC SQL Server Driver",
        ]
        for url, resp in list(responses.items())[:20]:
            if resp.status_code >= 500 and resp.body:
                for pattern in error_patterns:
                    if re.search(pattern, resp.body):
                        vulns.append(Vulnerability(
                            title="Verbose Error Page / Stack Trace Exposure",
                            description="The server returns detailed error messages exposing internal code/stack traces.",
                            severity=Severity.MEDIUM,
                            url=url,
                            evidence=f"Pattern matched: {pattern}",
                            remediation="Configure custom error pages and disable verbose error output in production",
                            tags=["error-disclosure", "stack-trace"],
                            source="custom",
                        ))
                        break
        return vulns


class NucleiScanner:
    """Integration with Project Discovery's Nuclei scanner."""

    async def scan(
        self,
        target: str,
        templates: List[str] = None,
        severity: List[str] = None,
    ) -> List[Vulnerability]:
        """Run nuclei scan against target."""
        if not await self._is_available():
            logger.warning("nuclei not found, skipping nuclei scan")
            return []

        templates = templates or config.get("vuln", "nuclei_templates", default=["cves", "exposures", "misconfiguration"])
        severity = severity or config.get("vuln", "severity", default=["critical", "high", "medium"])

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write(target + "\n")
            target_file = f.name

        with tempfile.NamedTemporaryFile(mode="r", suffix=".json", delete=False) as f:
            output_file = f.name

        cmd = [
            "nuclei",
            "-l", target_file,
            "-json",
            "-o", output_file,
            "-silent",
            "-severity", ",".join(severity),
        ]
        for tmpl in templates:
            cmd.extend(["-t", tmpl])

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.communicate(), timeout=300)
            return self._parse_output(output_file, target)
        except asyncio.TimeoutError:
            logger.warning("Nuclei scan timed out")
        except Exception as e:
            logger.error(f"Nuclei scan error: {e}")
        finally:
            import os
            for f in [target_file, output_file]:
                try:
                    os.unlink(f)
                except Exception:
                    pass

        return []

    def _parse_output(self, output_file: str, target: str) -> List[Vulnerability]:
        """Parse nuclei JSONL output."""
        vulns: List[Vulnerability] = []
        severity_map = {
            "critical": Severity.CRITICAL,
            "high": Severity.HIGH,
            "medium": Severity.MEDIUM,
            "low": Severity.LOW,
            "info": Severity.INFO,
        }

        try:
            with open(output_file, "r") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                        vulns.append(Vulnerability(
                            title=data.get("info", {}).get("name", "Unknown"),
                            description=data.get("info", {}).get("description", ""),
                            severity=severity_map.get(
                                data.get("info", {}).get("severity", "info"),
                                Severity.INFO,
                            ),
                            cvss_score=float(data.get("info", {}).get("cvss-metrics", {}).get("score", 0)),
                            cve_id=data.get("info", {}).get("classification", {}).get("cve-id", [None])[0],
                            url=data.get("matched-at", target),
                            evidence=data.get("extracted-results", [""])[0] if data.get("extracted-results") else "",
                            remediation=data.get("info", {}).get("remediation", ""),
                            references=data.get("info", {}).get("reference", []),
                            tags=data.get("info", {}).get("tags", []),
                            source="nuclei",
                            template_id=data.get("template-id"),
                        ))
                    except json.JSONDecodeError:
                        pass
        except FileNotFoundError:
            pass

        logger.info(f"Nuclei found {len(vulns)} vulnerabilities")
        return vulns

    @staticmethod
    async def _is_available() -> bool:
        try:
            proc = await asyncio.create_subprocess_exec(
                "nuclei", "-version",
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await proc.wait()
            return proc.returncode == 0
        except Exception:
            return False
