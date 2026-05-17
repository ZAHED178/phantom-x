"""
PHANTOM-X Advanced Web Crawler
Playwright-based dynamic crawler with JS rendering and endpoint discovery
"""
import asyncio
import hashlib
import re
import urllib.robotparser
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse, urlencode, parse_qs

from bs4 import BeautifulSoup
from loguru import logger

from config.settings import config, SCREENSHOTS_DIR
from core.models import Endpoint, EndpointType


# Patterns for endpoint extraction
JS_ENDPOINT_PATTERNS = [
    r"""(?:fetch|axios\.get|axios\.post|http\.get|http\.post|request)\s*\(\s*['"`]([^'"`]+)['"`]""",
    r"""(?:url|endpoint|apiUrl|baseUrl|API_URL)\s*[:=]\s*['"`]([^'"`]+)['"`]""",
    r"""['"`](/api/[^'"`\s]+)['"`]""",
    r"""['"`](/v\d+/[^'"`\s]+)['"`]""",
    r"""['"`](https?://[^'"`\s]+)['"`]""",
    r"""route\s*\(\s*['"`]([^'"`]+)['"`]""",
    r"""path\s*:\s*['"`]([^'"`]+)['"`]""",
]

# Regex patterns for security-sensitive JS content
SENSITIVE_JS_PATTERNS = {
    "api_key": [
        r"""(?:api[_-]?key|apikey)\s*[:=]\s*['"`]([A-Za-z0-9_\-]{20,})['"`]""",
        r"""['"`][A-Za-z0-9]{32,40}['"`]""",
    ],
    "firebase": [
        r"""firebaseConfig\s*=\s*\{([^}]+)\}""",
        r"""apiKey:\s*['"`]([^'"`]+)['"`]""",
    ],
    "aws": [
        r"""AKIA[0-9A-Z]{16}""",
        r"""(?:aws[_-]?secret|secret[_-]?access[_-]?key)\s*[:=]\s*['"`]([^'"`]+)['"`]""",
    ],
    "jwt_token": [
        r"""eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+""",
    ],
    "graphql": [
        r"""(?:graphql|gql)\s*(?:endpoint|url)\s*[:=]\s*['"`]([^'"`]+)['"`]""",
        r"""/graphql""",
    ],
    "cloud_storage": [
        r"""(?:s3\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net)/([^'"`\s]+)""",
    ],
    "private_key": [
        r"""-----BEGIN (?:RSA |EC |)PRIVATE KEY-----""",
    ],
    "password": [
        r"""(?:password|passwd|secret)\s*[:=]\s*['"`]([^'"`]{6,})['"`]""",
    ],
    "google_oauth": [
        r"""[0-9]+-[a-z0-9_]+\.apps\.googleusercontent\.com""",
    ],
    "stripe_key": [
        r"""(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{20,}""",
    ],
    "sendgrid": [
        r"""SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}""",
    ],
}


class WebCrawler:
    """
    Playwright-based async web crawler with endpoint and JS analysis.

    Capabilities:
    - Dynamic JS rendering
    - SPA route extraction
    - Form detection
    - API endpoint discovery
    - Screenshot capture
    - robots.txt + sitemap.xml parsing
    """

    def __init__(
        self,
        base_url: str,
        max_depth: int = None,
        max_pages: int = None,
        screenshot: bool = True,
        scan_id: str = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.base_domain = urlparse(base_url).netloc
        self.max_depth = max_depth or config.get("crawler", "max_depth", default=5)
        self.max_pages = max_pages or config.get("crawler", "max_pages", default=1000)
        self.screenshot = screenshot
        self.scan_id = scan_id

        self._visited: Set[str] = set()
        self._endpoints: Set[Endpoint] = set()
        self._js_urls: Set[str] = set()
        self._queue: asyncio.Queue = asyncio.Queue()
        self._screenshot_dir = SCREENSHOTS_DIR / (scan_id or "default")

        if screenshot:
            self._screenshot_dir.mkdir(parents=True, exist_ok=True)

    async def crawl(self) -> Tuple[List[Endpoint], List[str]]:
        """
        Main crawl entry point. Returns (endpoints, screenshot_paths).
        Uses Playwright when available, falls back to aiohttp.
        """
        try:
            from playwright.async_api import async_playwright
            return await self._crawl_playwright()
        except ImportError:
            logger.warning("Playwright not installed, using basic HTTP crawler")
            return await self._crawl_basic()

    async def _crawl_playwright(self) -> Tuple[List[Endpoint], List[str]]:
        """Playwright-based crawl with JS execution."""
        from playwright.async_api import async_playwright, TimeoutError as PWTimeout

        screenshots: List[str] = []
        timeout = config.get("crawler", "playwright_timeout", default=30000)

        async with async_playwright() as pw:
            browser = await pw.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
            )
            context = await browser.new_context(
                user_agent=config.get("general", "user_agent"),
                ignore_https_errors=True,
                viewport={"width": 1920, "height": 1080},
            )

            # Intercept network requests to capture API calls
            intercepted_urls: Set[str] = set()

            async def intercept_request(request):
                url = request.url
                if any(api in url for api in ["/api/", "/graphql", "/v1/", "/v2/"]):
                    endpoint = Endpoint(
                        url=url,
                        method=request.method,
                        endpoint_type=EndpointType.API,
                        source_url=self.base_url,
                    )
                    self._endpoints.add(endpoint)
                    intercepted_urls.add(url)

            # Parse robots.txt and sitemap first
            await self._parse_robots_txt()
            seed_urls = await self._parse_sitemap()
            await self._queue.put((self.base_url, 0))
            for url in seed_urls[:50]:
                await self._queue.put((url, 1))

            # Workers pool
            workers = min(5, config.get("general", "threads", default=50) // 10)
            page_count = 0

            async def crawl_worker():
                nonlocal page_count
                page = await context.new_page()
                page.on("request", intercept_request)

                while True:
                    try:
                        url, depth = self._queue.get_nowait()
                    except asyncio.QueueEmpty:
                        break

                    if url in self._visited or depth > self.max_depth:
                        continue
                    if page_count >= self.max_pages:
                        break

                    self._visited.add(url)
                    page_count += 1

                    try:
                        await page.goto(url, timeout=timeout, wait_until="networkidle")
                        await asyncio.sleep(1)  # Allow JS to settle

                        # Extract endpoints from DOM
                        html = await page.content()
                        endpoints, new_urls = self._extract_from_html(html, url, depth)
                        self._endpoints.update(endpoints)

                        # Queue new URLs
                        for new_url in new_urls:
                            if new_url not in self._visited:
                                await self._queue.put((new_url, depth + 1))

                        # Extract from inline scripts
                        scripts = await page.evaluate("""
                            () => Array.from(document.scripts)
                                .filter(s => !s.src)
                                .map(s => s.textContent)
                        """)
                        for script in scripts:
                            self._endpoints.update(self._extract_endpoints_from_js(script, url))

                        # Extract external JS URLs
                        js_src = await page.evaluate("""
                            () => Array.from(document.scripts)
                                .filter(s => s.src)
                                .map(s => s.src)
                        """)
                        self._js_urls.update(js_src)

                        # Screenshot
                        if self.screenshot:
                            path = await self._take_screenshot(page, url)
                            if path:
                                screenshots.append(path)

                    except PWTimeout:
                        logger.debug(f"Timeout crawling: {url}")
                    except Exception as e:
                        logger.debug(f"Crawl error for {url}: {e}")

                await page.close()

            # Run workers
            worker_tasks = [crawl_worker() for _ in range(workers)]
            await asyncio.gather(*worker_tasks)
            await browser.close()

        # Add discovered endpoints as Endpoint objects
        for url in self._js_urls:
            self._endpoints.add(Endpoint(
                url=url,
                method="GET",
                endpoint_type=EndpointType.URL,
                source_url=self.base_url,
            ))

        logger.info(f"Crawl complete: {len(self._endpoints)} endpoints, {len(screenshots)} screenshots")
        return list(self._endpoints), screenshots

    async def _crawl_basic(self) -> Tuple[List[Endpoint], List[str]]:
        """Basic aiohttp crawler fallback (no JS rendering)."""
        import aiohttp

        await self._parse_robots_txt()
        seed_urls = await self._parse_sitemap()
        to_visit = [(self.base_url, 0)] + [(u, 1) for u in seed_urls[:20]]
        screenshots: List[str] = []

        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=15),
            connector=aiohttp.TCPConnector(ssl=False),
            headers={"User-Agent": config.get("general", "user_agent")},
        ) as session:
            semaphore = asyncio.Semaphore(20)

            async def fetch_and_parse(url: str, depth: int):
                if url in self._visited or depth > self.max_depth:
                    return
                if len(self._visited) >= self.max_pages:
                    return

                self._visited.add(url)
                async with semaphore:
                    try:
                        async with session.get(url, allow_redirects=True) as resp:
                            if resp.status != 200:
                                return
                            html = await resp.text()
                            endpoints, new_urls = self._extract_from_html(html, url, depth)
                            self._endpoints.update(endpoints)
                            tasks = [fetch_and_parse(u, depth + 1) for u in new_urls if u not in self._visited]
                            await asyncio.gather(*tasks[:10], return_exceptions=True)
                    except Exception as e:
                        logger.debug(f"Fetch error {url}: {e}")

            await asyncio.gather(*[fetch_and_parse(u, d) for u, d in to_visit])

        return list(self._endpoints), screenshots

    def _extract_from_html(
        self, html: str, base_url: str, depth: int
    ) -> Tuple[Set[Endpoint], Set[str]]:
        """Extract endpoints and URLs from HTML content."""
        endpoints: Set[Endpoint] = set()
        new_urls: Set[str] = set()
        soup = BeautifulSoup(html, "html.parser")

        # Extract all links
        for tag in soup.find_all(["a", "link"], href=True):
            href = tag.get("href", "")
            if not href or href.startswith(("javascript:", "mailto:", "#")):
                continue
            full_url = urljoin(base_url, href)
            parsed = urlparse(full_url)
            if parsed.netloc == self.base_domain:
                clean_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                if parsed.query:
                    clean_url += f"?{parsed.query}"
                new_urls.add(clean_url)
                params = list(parse_qs(parsed.query).keys())
                endpoints.add(Endpoint(
                    url=clean_url,
                    method="GET",
                    endpoint_type=EndpointType.URL,
                    parameters=params,
                    source_url=base_url,
                ))

        # Extract forms
        for form in soup.find_all("form"):
            action = form.get("action", "")
            method = (form.get("method", "GET")).upper()
            full_url = urljoin(base_url, action) if action else base_url
            params = [inp.get("name", "") for inp in form.find_all(["input", "select", "textarea"]) if inp.get("name")]
            endpoints.add(Endpoint(
                url=full_url,
                method=method,
                endpoint_type=EndpointType.FORM_ACTION,
                parameters=params,
                source_url=base_url,
            ))

        # Extract API calls from script tags
        for script in soup.find_all("script"):
            if not script.get("src") and script.string:
                js_endpoints = self._extract_endpoints_from_js(script.string, base_url)
                endpoints.update(js_endpoints)

        # JS source files
        for script in soup.find_all("script", src=True):
            src = urljoin(base_url, script["src"])
            self._js_urls.add(src)

        return endpoints, new_urls

    def _extract_endpoints_from_js(self, js_content: str, source_url: str) -> Set[Endpoint]:
        """Extract API endpoints from JavaScript content."""
        endpoints: Set[Endpoint] = set()

        for pattern in JS_ENDPOINT_PATTERNS:
            for match in re.finditer(pattern, js_content, re.IGNORECASE):
                url = match.group(1)
                if not url or len(url) > 200:
                    continue
                if url.startswith("/"):
                    full_url = f"{urlparse(self.base_url).scheme}://{self.base_domain}{url}"
                elif url.startswith("http"):
                    full_url = url
                else:
                    continue

                endpoint_type = EndpointType.API if "/api/" in url else EndpointType.JS_ROUTE
                if "graphql" in url.lower():
                    endpoint_type = EndpointType.GRAPHQL

                endpoints.add(Endpoint(
                    url=full_url,
                    method="GET",
                    endpoint_type=endpoint_type,
                    source_url=source_url,
                    source_file=source_url if ".js" in source_url else None,
                ))

        return endpoints

    async def _parse_robots_txt(self) -> Set[str]:
        """Parse robots.txt for disallowed and additional paths."""
        import aiohttp
        urls: Set[str] = set()
        robots_url = f"{self.base_url}/robots.txt"

        try:
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=10),
                connector=aiohttp.TCPConnector(ssl=False),
            ) as session:
                async with session.get(robots_url) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        for line in text.splitlines():
                            line = line.strip()
                            if line.lower().startswith(("disallow:", "allow:", "sitemap:")):
                                _, _, path = line.partition(":")
                                path = path.strip()
                                if path and not path.endswith("*"):
                                    full_url = urljoin(self.base_url, path)
                                    urls.add(full_url)
                                    # Add disallowed paths as interesting endpoints
                                    self._endpoints.add(Endpoint(
                                        url=full_url,
                                        method="GET",
                                        endpoint_type=EndpointType.URL,
                                        source_url=robots_url,
                                    ))
        except Exception:
            pass

        return urls

    async def _parse_sitemap(self) -> List[str]:
        """Parse sitemap.xml for URLs."""
        import aiohttp
        urls: List[str] = []
        sitemap_urls = [
            f"{self.base_url}/sitemap.xml",
            f"{self.base_url}/sitemap_index.xml",
        ]

        for sitemap_url in sitemap_urls:
            try:
                async with aiohttp.ClientSession(
                    timeout=aiohttp.ClientTimeout(total=10),
                    connector=aiohttp.TCPConnector(ssl=False),
                ) as session:
                    async with session.get(sitemap_url) as resp:
                        if resp.status == 200:
                            text = await resp.text()
                            matches = re.findall(r"<loc>([^<]+)</loc>", text)
                            for match in matches:
                                parsed = urlparse(match)
                                if parsed.netloc == self.base_domain:
                                    urls.append(match)
                            if urls:
                                logger.debug(f"Sitemap found {len(urls)} URLs")
                                break
            except Exception:
                pass

        return urls[:500]

    async def _take_screenshot(self, page, url: str) -> Optional[str]:
        """Take a screenshot of the current page."""
        try:
            url_hash = hashlib.md5(url.encode()).hexdigest()[:8]
            filename = f"screenshot_{url_hash}.png"
            path = str(self._screenshot_dir / filename)
            await page.screenshot(path=path, full_page=False, timeout=10000)
            return path
        except Exception as e:
            logger.debug(f"Screenshot failed for {url}: {e}")
            return None
