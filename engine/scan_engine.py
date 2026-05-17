"""
PHANTOM-X Core Scan Engine
Orchestrates all modules: recon → crawl → analyze → vuln → report
"""
import asyncio
from datetime import datetime
from typing import Dict, List, Optional

from loguru import logger

from config.settings import config
from core.http_client import PhantomHTTPClient
from core.models import (
    HTTPResponse, ScanResult, ScanStatus, Target
)
from modules.recon.subdomain import SubdomainEnumerator
from modules.recon.fingerprint import (
    DNSAnalyzer, SecurityHeaderAnalyzer, TechFingerprinter
)
from modules.crawler.web_crawler import WebCrawler
from modules.analysis.js_analyzer import JSAnalyzer
from modules.vuln.checker import NucleiScanner, VulnChecker
from modules.intelligence.correlator import IntelligenceEngine
from reporting.reporter import ReportGenerator
from storage.database import StorageManager


class PhantomEngine:
    """
    Main orchestration engine for PHANTOM-X scans.

    Pipeline:
    1. Reconnaissance  → subdomains, DNS, ASN
    2. HTTP Probing    → response, headers, technologies
    3. Crawling        → endpoints, forms, JS routes
    4. JS Analysis     → secrets, API keys, config leaks
    5. Vuln Scanning   → custom checks + nuclei
    6. Intelligence    → correlation, scoring, dedup
    7. Reporting       → HTML, JSON, Markdown
    """

    def __init__(
        self,
        target: str,
        scan_id: Optional[str] = None,
        modules: Optional[List[str]] = None,
        output_formats: Optional[List[str]] = None,
        config_file: Optional[str] = None,
    ):
        if config_file:
            config.load_file(config_file)

        self.target = Target(
            domain=target.replace("https://", "").replace("http://", "").split("/")[0],
            url=target if target.startswith("http") else f"https://{target}",
        )
        if scan_id:
            self.target.scan_id = scan_id

        self.modules = modules or ["recon", "crawl", "js", "vuln", "report"]
        self.output_formats = output_formats or ["html", "json", "markdown"]

        self.result = ScanResult(
            scan_id=self.target.scan_id,
            target=self.target,
        )

        self.db = StorageManager()
        self._http_cache: Dict[str, HTTPResponse] = {}
        self._js_urls: List[str] = []

    async def run(self) -> ScanResult:
        """Execute the full scan pipeline."""
        self.result.status = ScanStatus.RUNNING
        self.result.started_at = datetime.utcnow()
        self.db.create_scan(self.result)

        logger.info(f"PHANTOM-X scan started: {self.target.domain} [{self.target.scan_id[:8]}]")

        try:
            async with PhantomHTTPClient() as client:
                self._client = client

                # ── Stage 1: Reconnaissance ──────────────────────────────
                if "recon" in self.modules:
                    await self._stage_recon()

                # ── Stage 2: HTTP Analysis ────────────────────────────────
                await self._stage_http_analysis()

                # ── Stage 3: Crawling ─────────────────────────────────────
                if "crawl" in self.modules:
                    await self._stage_crawl()

                # ── Stage 4: JavaScript Intelligence ─────────────────────
                if "js" in self.modules:
                    await self._stage_js_analysis()

                # ── Stage 5: Vulnerability Assessment ────────────────────
                if "vuln" in self.modules:
                    await self._stage_vuln_scan()

                # ── Stage 6: Intelligence Correlation ────────────────────
                await self._stage_intelligence()

                # ── Stage 7: Reporting ────────────────────────────────────
                if "report" in self.modules:
                    await self._stage_reporting()

            self.result.status = ScanStatus.COMPLETED
            self.result.completed_at = datetime.utcnow()

        except asyncio.CancelledError:
            self.result.status = ScanStatus.CANCELLED
            self.result.error = "Scan cancelled by user"
        except Exception as e:
            logger.exception(f"Scan failed: {e}")
            self.result.status = ScanStatus.FAILED
            self.result.error = str(e)
            self.result.completed_at = datetime.utcnow()

        finally:
            self.db.save_full_result(self.result)
            duration = self.result.duration
            logger.info(
                f"Scan complete: {self.result.status.value} | "
                f"{len(self.result.vulnerabilities)} vulns | "
                f"Risk: {self.result.risk_score:.1f}/10 | "
                f"Duration: {duration:.0f}s" if duration else "Scan complete"
            )

        return self.result

    # ─── Stages ────────────────────────────────────────────────────────────

    async def _stage_recon(self):
        """Stage 1: Subdomain enumeration and DNS analysis."""
        logger.info("[1/7] Reconnaissance — subdomain enumeration")

        enable_brute = config.get("recon", "enable_brute", default=False)
        enumerator = SubdomainEnumerator(self.target.domain)
        self.result.subdomains = await enumerator.enumerate(enable_brute=enable_brute)

        # DNS analysis on primary domain
        dns = DNSAnalyzer()
        dns_records = await dns.analyze(self.target.domain)

        # Get ASN info for first IP
        if self.result.subdomains:
            alive = [s for s in self.result.subdomains if s.ip_addresses]
            if alive:
                first_ip = alive[0].ip_addresses[0]
                asn_info = await dns.get_asn_info(first_ip)
                if asn_info:
                    self.result.stats["asn"] = asn_info

        logger.info(f"  ↳ Found {len(self.result.subdomains)} subdomains")

    async def _stage_http_analysis(self):
        """Stage 2: HTTP probe, header & tech fingerprinting."""
        logger.info("[2/7] HTTP Analysis — fingerprinting target")

        # Probe main target
        response = await self._client.get(self.target.url, cache=True)
        if response:
            self._http_cache[self.target.url] = response

            # Technology fingerprinting
            fingerprinter = TechFingerprinter()
            techs = fingerprinter.fingerprint(response)
            self.result.technologies.extend(techs)

            # Security header analysis
            header_analyzer = SecurityHeaderAnalyzer()
            self.result.security_headers = header_analyzer.analyze(response)

        # Probe alive subdomains
        alive_subs = [
            s for s in self.result.subdomains
            if s.is_alive and s.https_status in [200, 301, 302, 403]
        ][:20]

        for sub in alive_subs:
            url = f"https://{sub.domain}"
            resp = await self._client.get(url, cache=True)
            if resp:
                self._http_cache[url] = resp
                techs = TechFingerprinter().fingerprint(resp)
                self.result.technologies.extend(techs)

        logger.info(f"  ↳ Detected {len(self.result.technologies)} technologies")

    async def _stage_crawl(self):
        """Stage 3: Web crawling and endpoint discovery."""
        logger.info("[3/7] Crawling — endpoint discovery")

        screenshot_enabled = config.get("crawler", "screenshot", default=True)
        crawler = WebCrawler(
            base_url=self.target.url,
            max_depth=config.get("crawler", "max_depth", default=4),
            max_pages=config.get("crawler", "max_pages", default=500),
            screenshot=screenshot_enabled,
            scan_id=self.result.scan_id,
        )

        endpoints, screenshots = await crawler.crawl()
        self.result.endpoints.extend(endpoints)
        self.result.screenshots.extend(screenshots)

        # Collect JS URLs for later analysis
        self._js_urls = [
            e.url for e in endpoints if e.url.endswith(".js")
        ]

        logger.info(
            f"  ↳ Found {len(endpoints)} endpoints, "
            f"{len(self._js_urls)} JS files, "
            f"{len(screenshots)} screenshots"
        )

    async def _stage_js_analysis(self):
        """Stage 4: JavaScript intelligence extraction."""
        logger.info("[4/7] JavaScript Intelligence")

        analyzer = JSAnalyzer(self.target.url)
        findings = await analyzer.analyze_js_files(self._js_urls)
        self.result.js_findings.extend(findings)

        # Check GraphQL introspection
        graphql_endpoints = [
            e for e in self.result.endpoints
            if "graphql" in e.url.lower()
        ]
        for ep in graphql_endpoints[:3]:
            finding = await analyzer.check_graphql_introspection(ep.url)
            if finding:
                self.result.js_findings.append(finding)

        logger.info(f"  ↳ {len(findings)} JS findings")

    async def _stage_vuln_scan(self):
        """Stage 5: Vulnerability scanning."""
        logger.info("[5/7] Vulnerability Assessment")

        # Custom checks
        checker = VulnChecker(self.target.url)
        custom_vulns = await checker.run_all_checks(
            endpoints=self.result.endpoints,
            http_responses=self._http_cache,
            technologies=self.result.technologies,
        )
        self.result.vulnerabilities.extend(custom_vulns)
        logger.info(f"  ↳ Custom checks: {len(custom_vulns)} findings")

        # Nuclei scan
        if config.get("vuln", "nuclei_enabled", default=True):
            nuclei = NucleiScanner()
            nuclei_vulns = await nuclei.scan(self.target.url)
            self.result.vulnerabilities.extend(nuclei_vulns)
            logger.info(f"  ↳ Nuclei: {len(nuclei_vulns)} findings")

        logger.info(f"  ↳ Total: {len(self.result.vulnerabilities)} vulnerabilities")

    async def _stage_intelligence(self):
        """Stage 6: Intelligence correlation and scoring."""
        logger.info("[6/7] Intelligence Correlation")

        engine = IntelligenceEngine(self.result)
        self.result = engine.analyze()

        logger.info(
            f"  ↳ Risk score: {self.result.risk_score:.1f}/10 | "
            f"{len(self.result.vulnerabilities)} unique vulns"
        )

    async def _stage_reporting(self):
        """Stage 7: Generate reports."""
        logger.info("[7/7] Generating Reports")

        reporter = ReportGenerator(self.result)
        report_paths = reporter.generate_all()

        self.result.stats["report_paths"] = report_paths
        for fmt, path in report_paths.items():
            logger.info(f"  ↳ {fmt.upper()}: {path}")
