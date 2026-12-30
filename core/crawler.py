import requests
import time
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs
import config


class Crawler:
    def __init__(self, base_url, session=None, log_fn=None):
        self.base_url = base_url
        self.base_domain = urlparse(base_url).netloc
        self.visited = set()
        self.urls_with_params = []
        self.forms = []
        self.log = log_fn or print
        # Reuse authenticated session if provided
        if session:
            self.session = session
        else:
            self.session = requests.Session()
            self.session.headers.update({"User-Agent": config.USER_AGENT})

    def crawl(self, url=None, depth=0):
        if depth > config.MAX_CRAWL_DEPTH:
            return
        if len(self.visited) >= config.MAX_URLS:
            return

        url = url or self.base_url
        if url in self.visited:
            return
        self.visited.add(url)

        self.log(f"[CRAWL] → {url[:70]}")
        try:
            resp = self.session.get(
                url, timeout=config.SCAN_TIMEOUT,
                verify=False, allow_redirects=True
            )
        except Exception as e:
            self.log(f"[CRAWL] Error: {e}")
            return

        # Collect GET param URLs
        parsed = urlparse(url)
        if parsed.query:
            params = parse_qs(parsed.query)
            self.urls_with_params.append({
                "url": url,
                "params": {k: v[0] for k, v in params.items()},
                "method": "GET"
            })

        soup = BeautifulSoup(resp.text, "lxml")
        self._extract_forms(url, soup)

        for link in soup.find_all("a", href=True):
            href = link["href"].strip()
            if href.startswith(("javascript:", "#", "mailto:")):
                continue
            full = urljoin(url, href)
            p = urlparse(full)
            if (p.netloc == self.base_domain
                    and full not in self.visited
                    and p.scheme in ("http", "https")
                    and len(self.visited) < config.MAX_URLS):
                time.sleep(config.REQUEST_DELAY)
                self.crawl(full, depth + 1)

    def _extract_forms(self, url, soup):
        for form in soup.find_all("form"):
            action = form.get("action", "")
            method = form.get("method", "get").upper()
            full_action = urljoin(url, action) if action else url

            inputs = {}
            for inp in form.find_all(["input", "textarea", "select"]):
                name = inp.get("name")
                itype = inp.get("type", "text").lower()
                if name and itype not in ("submit", "button",
                                          "reset", "image", "file"):
                    val = inp.get("value", "")
                    if not val or itype == "password":
                        val = "test123"
                    inputs[name] = val

            if inputs:
                self.forms.append({
                    "url": full_action,
                    "params": inputs,
                    "method": method,
                    "source_url": url
                })
                self.log(f"[CRAWL] Form found: {method} {full_action[:60]} "
                         f"params={list(inputs.keys())}")

    def get_targets(self):
        return {
            "urls_with_params": self.urls_with_params[:config.MAX_URLS],
            "forms": self.forms[:config.MAX_URLS],
            "all_visited": list(self.visited)
        }