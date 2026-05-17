"""
PHANTOM-X Subdomain Reconnaissance Module
Discovers subdomains using multiple sources and tools
"""
import asyncio
import json
import re
import socket
import subprocess
from typing import Dict, List, Optional, Set
from urllib.parse import urlparse

import aiohttp
from loguru import logger

from config.settings import config
from core.http_client import PhantomHTTPClient
from core.models import Subdomain


# Certificate Transparency log sources
CT_LOG_SOURCES = [
    "https://crt.sh/?q={domain}&output=json",
    "https://certspotter.com/api/v0/certs?domain={domain}&include_subdomains=true&expand=dns_names",
]

# HackerTarget API (free tier)
HACKERTARGET_URL = "https://api.hackertarget.com/hostsearch/?q={domain}"

# Common subdomains for brute forcing
COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "smtp", "pop", "ns1", "ns2", "ns3", "webmail",
    "dev", "staging", "test", "api", "admin", "portal", "secure", "vpn",
    "remote", "mobile", "app", "apps", "auth", "login", "sso", "beta",
    "blog", "cdn", "cloud", "dashboard", "db", "demo", "docs", "git",
    "help", "img", "images", "intranet", "jenkins", "jira", "kibana",
    "media", "monitor", "old", "prod", "qa", "registry", "search",
    "shop", "store", "support", "wiki", "ws", "api2", "v1", "v2",
    "backend", "internal", "office", "proxy", "assets", "static",
    "download", "upload", "service", "services", "nagios", "grafana",
]


class SubdomainEnumerator:
    """
    Multi-source subdomain discovery engine.

    Sources:
    - Certificate Transparency logs (crt.sh, certspotter)
    - HackerTarget API
    - subfinder (if installed)
    - amass (if installed)
    - DNS brute force (optional)
    """

    def __init__(self, domain: str):
        self.domain = domain.lower().strip()
        self._discovered: Set[str] = set()

    async def enumerate(self, enable_brute: bool = False) -> List[Subdomain]:
        """Run all enumeration sources concurrently."""
        logger.info(f"Starting subdomain enumeration for {self.domain}")

        tasks = [
            self._from_crtsh(),
            self._from_hackertarget(),
        ]

        # Run external tools if available
        if await self._tool_available("subfinder"):
            tasks.append(self._from_subfinder())
        if await self._tool_available("amass"):
            tasks.append(self._from_amass())

        if enable_brute:
            tasks.append(self._brute_force_dns())

        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Merge all results
        all_subdomains: Set[str] = set()
        for result in results:
            if isinstance(result, set):
                all_subdomains |= result
            elif isinstance(result, list):
                all_subdomains |= set(result)
            elif isinstance(result, Exception):
                logger.debug(f"Source error: {result}")

        # Resolve and validate each subdomain
        return await self._resolve_subdomains(all_subdomains)

    async def _from_crtsh(self) -> Set[str]:
        """Enumerate subdomains from crt.sh Certificate Transparency logs."""
        found = set()
        url = f"https://crt.sh/?q=%.{self.domain}&output=json"

        try:
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=30),
                connector=aiohttp.TCPConnector(ssl=False),
            ) as session:
                async with session.get(url) as resp:
                    if resp.status == 200:
                        data = await resp.json(content_type=None)
                        for cert in data:
                            names = cert.get("name_value", "")
                            for name in names.split("\n"):
                                name = name.strip().lower()
                                name = name.lstrip("*.")
                                if name.endswith(f".{self.domain}") or name == self.domain:
                                    found.add(name)
            logger.debug(f"crt.sh found {len(found)} subdomains")
        except Exception as e:
            logger.debug(f"crt.sh error: {e}")

        return found

    async def _from_hackertarget(self) -> Set[str]:
        """Enumerate via HackerTarget API."""
        found = set()
        url = f"https://api.hackertarget.com/hostsearch/?q={self.domain}"

        try:
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=20),
            ) as session:
                async with session.get(url) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        for line in text.strip().split("\n"):
                            if "," in line:
                                subdomain = line.split(",")[0].strip().lower()
                                if subdomain.endswith(f".{self.domain}") or subdomain == self.domain:
                                    found.add(subdomain)
            logger.debug(f"HackerTarget found {len(found)} subdomains")
        except Exception as e:
            logger.debug(f"HackerTarget error: {e}")

        return found

    async def _from_subfinder(self) -> Set[str]:
        """Run subfinder tool for subdomain discovery."""
        found = set()
        try:
            proc = await asyncio.create_subprocess_exec(
                "subfinder", "-d", self.domain,
                "-silent", "-o", "/dev/stdout",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=120)
            if stdout:
                for line in stdout.decode().strip().split("\n"):
                    line = line.strip().lower()
                    if line and (line.endswith(f".{self.domain}") or line == self.domain):
                        found.add(line)
            logger.debug(f"subfinder found {len(found)} subdomains")
        except Exception as e:
            logger.debug(f"subfinder error: {e}")

        return found

    async def _from_amass(self) -> Set[str]:
        """Run amass tool for subdomain discovery."""
        found = set()
        try:
            proc = await asyncio.create_subprocess_exec(
                "amass", "enum", "-passive", "-d", self.domain,
                "-nocolor",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=300)
            if stdout:
                for line in stdout.decode().strip().split("\n"):
                    line = line.strip().lower()
                    if line and (line.endswith(f".{self.domain}") or line == self.domain):
                        found.add(line)
            logger.debug(f"amass found {len(found)} subdomains")
        except Exception as e:
            logger.debug(f"amass error: {e}")

        return found

    async def _brute_force_dns(self) -> Set[str]:
        """DNS brute force with common subdomain wordlist."""
        found = set()
        resolvers = config.get("recon", "dns_resolvers", default=["8.8.8.8"])
        candidates = [f"{sub}.{self.domain}" for sub in COMMON_SUBDOMAINS]

        semaphore = asyncio.Semaphore(100)

        async def resolve_one(fqdn: str) -> Optional[str]:
            async with semaphore:
                loop = asyncio.get_event_loop()
                try:
                    await asyncio.wait_for(
                        loop.getaddrinfo(fqdn, None),
                        timeout=3,
                    )
                    return fqdn
                except Exception:
                    return None

        tasks = [resolve_one(c) for c in candidates]
        results = await asyncio.gather(*tasks)
        found = {r for r in results if r is not None}
        logger.debug(f"Brute force found {len(found)} subdomains")
        return found

    async def _resolve_subdomains(self, subdomains: Set[str]) -> List[Subdomain]:
        """Resolve each subdomain to IPs and check liveness."""
        loop = asyncio.get_event_loop()
        semaphore = asyncio.Semaphore(50)
        resolved: List[Subdomain] = []

        async def resolve_one(domain: str) -> Optional[Subdomain]:
            async with semaphore:
                sub = Subdomain(domain=domain, parent_domain=self.domain)
                try:
                    info = await asyncio.wait_for(
                        loop.getaddrinfo(domain, None), timeout=5
                    )
                    ips = list({addr[4][0] for addr in info})
                    sub.ip_addresses = ips
                    sub.is_alive = True
                except Exception:
                    sub.is_alive = False
                return sub

        tasks = [resolve_one(s) for s in subdomains if s]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        resolved = [r for r in results if isinstance(r, Subdomain)]

        # HTTP probe for alive subdomains
        alive = [s for s in resolved if s.is_alive]
        if alive:
            await self._http_probe(alive)

        logger.info(
            f"Resolved {len(resolved)} subdomains, {sum(1 for s in resolved if s.is_alive)} alive"
        )
        return resolved

    async def _http_probe(self, subdomains: List[Subdomain]) -> None:
        """Probe HTTP/HTTPS status for alive subdomains."""
        semaphore = asyncio.Semaphore(30)

        async def probe(sub: Subdomain):
            async with semaphore:
                async with aiohttp.ClientSession(
                    timeout=aiohttp.ClientTimeout(total=10),
                    connector=aiohttp.TCPConnector(ssl=False),
                ) as session:
                    for scheme, attr in [("http", "http_status"), ("https", "https_status")]:
                        url = f"{scheme}://{sub.domain}"
                        try:
                            async with session.head(url, allow_redirects=True) as resp:
                                setattr(sub, attr, resp.status)
                        except Exception:
                            pass

        await asyncio.gather(*[probe(s) for s in subdomains], return_exceptions=True)

    @staticmethod
    async def _tool_available(tool: str) -> bool:
        """Check if an external tool is installed."""
        try:
            proc = await asyncio.create_subprocess_exec(
                "which", tool,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await proc.wait()
            return proc.returncode == 0
        except Exception:
            return False
