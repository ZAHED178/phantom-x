"""
PHANTOM-X HTTP Client
Async HTTP client with rate limiting, retry logic, and connection pooling
"""
import asyncio
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import aiohttp
import httpx
from loguru import logger

from config.settings import config
from core.models import HTTPResponse


class RateLimiter:
    """Token bucket rate limiter for async requests."""

    def __init__(self, rate: int = 100):
        self.rate = rate
        self._tokens = rate
        self._last_refill = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self):
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_refill
            refill = elapsed * self.rate
            self._tokens = min(self.rate, self._tokens + refill)
            self._last_refill = now

            if self._tokens < 1:
                wait = (1 - self._tokens) / self.rate
                await asyncio.sleep(wait)
                self._tokens = 0
            else:
                self._tokens -= 1


class PhantomHTTPClient:
    """
    Production-grade async HTTP client for PHANTOM-X.

    Features:
    - Connection pooling
    - Rate limiting
    - Automatic retries with exponential backoff
    - Custom User-Agent
    - SSL verification control
    - Response caching
    - Timeout management
    """

    DEFAULT_HEADERS = {
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "keep-alive",
    }

    def __init__(
        self,
        rate_limit: int = None,
        timeout: int = None,
        verify_ssl: bool = None,
        proxy: Optional[str] = None,
        max_connections: int = 100,
        max_keepalive: int = 20,
    ):
        self.rate_limit = rate_limit or config.get("general", "rate_limit", default=100)
        self.timeout = timeout or config.get("general", "timeout", default=30)
        self.verify_ssl = verify_ssl if verify_ssl is not None else config.get("general", "verify_ssl", default=False)
        self.proxy = proxy
        self.max_connections = max_connections
        self.max_keepalive = max_keepalive

        self._rate_limiter = RateLimiter(self.rate_limit)
        self._client: Optional[httpx.AsyncClient] = None
        self._session_cache: Dict[str, HTTPResponse] = {}

    async def __aenter__(self):
        await self._init_client()
        return self

    async def __aexit__(self, *args):
        await self.close()

    async def _init_client(self):
        """Initialize the HTTPX async client."""
        limits = httpx.Limits(
            max_connections=self.max_connections,
            max_keepalive_connections=self.max_keepalive,
        )
        headers = {
            **self.DEFAULT_HEADERS,
            "User-Agent": config.get("general", "user_agent"),
        }
        self._client = httpx.AsyncClient(
            limits=limits,
            timeout=httpx.Timeout(self.timeout),
            verify=self.verify_ssl,
            headers=headers,
            proxy=self.proxy,
            follow_redirects=True,
            max_redirects=config.get("general", "max_redirects", default=10),
        )

    async def close(self):
        if self._client:
            await self._client.aclose()
            self._client = None

    async def get(
        self,
        url: str,
        headers: Optional[Dict] = None,
        retries: int = 3,
        cache: bool = False,
    ) -> Optional[HTTPResponse]:
        """Perform GET request with retry logic."""
        if cache and url in self._session_cache:
            return self._session_cache[url]

        if not self._client:
            await self._init_client()

        await self._rate_limiter.acquire()

        for attempt in range(retries):
            try:
                start = time.monotonic()
                response = await self._client.get(url, headers=headers)
                elapsed = time.monotonic() - start

                result = HTTPResponse(
                    url=str(response.url),
                    status_code=response.status_code,
                    headers=dict(response.headers),
                    body=response.text,
                    content_type=response.headers.get("content-type"),
                    server=response.headers.get("server"),
                    response_time=elapsed,
                )

                if cache:
                    self._session_cache[url] = result

                return result

            except httpx.TimeoutException:
                logger.debug(f"Timeout on {url} (attempt {attempt + 1}/{retries})")
            except httpx.TooManyRedirects:
                logger.debug(f"Too many redirects: {url}")
                return None
            except (httpx.ConnectError, httpx.RemoteProtocolError) as e:
                logger.debug(f"Connection error on {url}: {e}")
            except Exception as e:
                logger.warning(f"Unexpected error fetching {url}: {e}")
                return None

            if attempt < retries - 1:
                await asyncio.sleep(2 ** attempt)

        return None

    async def head(self, url: str, headers: Optional[Dict] = None) -> Optional[HTTPResponse]:
        """Perform HEAD request."""
        if not self._client:
            await self._init_client()

        await self._rate_limiter.acquire()
        try:
            response = await self._client.head(url, headers=headers)
            return HTTPResponse(
                url=str(response.url),
                status_code=response.status_code,
                headers=dict(response.headers),
                content_type=response.headers.get("content-type"),
                server=response.headers.get("server"),
            )
        except Exception as e:
            logger.debug(f"HEAD request failed for {url}: {e}")
            return None

    async def post(
        self,
        url: str,
        data: Optional[Dict] = None,
        json: Optional[Dict] = None,
        headers: Optional[Dict] = None,
    ) -> Optional[HTTPResponse]:
        """Perform POST request."""
        if not self._client:
            await self._init_client()

        await self._rate_limiter.acquire()
        try:
            start = time.monotonic()
            response = await self._client.post(url, data=data, json=json, headers=headers)
            elapsed = time.monotonic() - start

            return HTTPResponse(
                url=str(response.url),
                status_code=response.status_code,
                headers=dict(response.headers),
                body=response.text,
                content_type=response.headers.get("content-type"),
                response_time=elapsed,
            )
        except Exception as e:
            logger.debug(f"POST request failed for {url}: {e}")
            return None

    async def probe_urls(
        self, urls: List[str], workers: int = 50
    ) -> List[Tuple[str, Optional[HTTPResponse]]]:
        """Probe multiple URLs concurrently."""
        semaphore = asyncio.Semaphore(workers)
        results = []

        async def probe_one(url: str):
            async with semaphore:
                resp = await self.head(url)
                if resp is None:
                    resp = await self.get(url)
                return url, resp

        tasks = [probe_one(url) for url in urls]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        return [(r[0], r[1]) for r in results if isinstance(r, tuple)]
