import threading
import time
import requests
import warnings
from datetime import datetime
from urllib3.exceptions import InsecureRequestWarning
warnings.filterwarnings("ignore", category=InsecureRequestWarning)

from core.crawler import Crawler
from core.sqli import SQLiScanner
from core.xss import XSSScanner
from core.ssrf import SSRFScanner
import config


class Scanner:
    def __init__(self, target_url, scan_types, state,
                 auth_cookie="", custom_headers=None):
        self.target_url = target_url
        self.scan_types = scan_types
        self.state = state
        self.auth_cookie = auth_cookie
        self.custom_headers = custom_headers or {}
        self._stop = False
        self.session = self._build_session()

    def _build_session(self):
        s = requests.Session()
        s.headers.update({"User-Agent": config.USER_AGENT})
        # Inject auth cookie (e.g. DVWA: PHPSESSID=xxx; security=low)
        if self.auth_cookie:
            for part in self.auth_cookie.split(";"):
                part = part.strip()
                if "=" in part:
                    k, v = part.split("=", 1)
                    s.cookies.set(k.strip(), v.strip())
        # Custom headers (e.g. Authorization: Bearer ...)
        s.headers.update(self.custom_headers)
        return s

    def stop(self):
        self._stop = True

    def log(self, message):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.state["logs"].append(f"{ts} — {message}")

    def run(self):
        try:
            self._run_scan()
        except Exception as e:
            self.log(f"[ERROR] Scanner crashed: {e}")
            import traceback
            self.log(f"[ERROR] {traceback.format_exc()[:300]}")
        finally:
            self.state["running"] = False
            self.state["progress"] = 100
            self.log("[INFO] ✓ Scan complete.")

    def _run_scan(self):
        self.log(f"[INFO] Starting AutoVulnX on: {self.target_url}")
        self.log(f"[INFO] Scan types: {', '.join(self.scan_types)}")
        if self.auth_cookie:
            self.log(f"[INFO] Auth cookie provided ({len(self.auth_cookie)} chars)")

        # Phase 1: Connectivity check
        self.log("[INFO] Checking target connectivity...")
        try:
            r = self.session.get(self.target_url, timeout=10, verify=False)
            self.log(f"[INFO] Target responded: HTTP {r.status_code} "
                     f"({len(r.text)} bytes)")
        except Exception as e:
            self.log(f"[ERROR] Cannot reach target: {e}")
            return

        # Phase 2: Crawl
        self.log("[CRAWL] Starting web crawler...")
        crawler = Crawler(self.target_url, self.session, log_fn=self.log)
        crawler.crawl()
        targets = crawler.get_targets()

        visited = len(targets["all_visited"])
        param_count = len(targets["urls_with_params"])
        form_count = len(targets["forms"])

        self.log(f"[CRAWL] ✓ Visited {visited} URLs")
        self.log(f"[CRAWL] ✓ Found {param_count} URLs with parameters")
        self.log(f"[CRAWL] ✓ Found {form_count} forms")

        # Populate assets
        for url in targets["all_visited"]:
            self.state["results"]["assets"].append({"url": url})

        if self._stop:
            return

        all_targets = targets["urls_with_params"] + targets["forms"]
        self.state["total_targets"] = max(len(all_targets), 1)

        if not all_targets:
            self.log("[WARN] No injectable parameters found.")
            self.log("[WARN] Try a target with forms or query params (?id=1)")
            return

        self.log(f"[SCAN] Testing {len(all_targets)} injection points...")

        sqli = SQLiScanner(self.session, self.log)
        xss  = XSSScanner(self.session, self.log)
        ssrf = SSRFScanner(self.session, self.log)

        for i, tgt in enumerate(all_targets):
            if self._stop:
                self.log("[INFO] Scan stopped by user.")
                return

            pct = int((i / len(all_targets)) * 100)
            self.state["progress"] = pct
            short_url = tgt["url"][:55]
            self.log(f"[SCAN] [{i+1}/{len(all_targets)}] "
                     f"{tgt.get('method','GET')} {short_url}")

            findings = []
            if "sqli" in self.scan_types:
                findings += sqli.scan(tgt)
            if "xss" in self.scan_types:
                findings += xss.scan(tgt)
            if "ssrf" in self.scan_types:
                findings += ssrf.scan(tgt)

            self.state["results"]["vulnerabilities"].extend(findings)
            if findings:
                for f in findings:
                    self.log(
                        f"[VULN] ★ {f['severity']} {f['type']} "
                        f"| param={f['parameter']} | {f['url'][:50]}"
                    )

        total = len(self.state["results"]["vulnerabilities"])
        crit  = len([v for v in self.state["results"]["vulnerabilities"]
                     if v["severity"] == "Critical"])
        high  = len([v for v in self.state["results"]["vulnerabilities"]
                     if v["severity"] == "High"])
        self.log(f"[INFO] ━━━━━━━━━━━━━━━━━━━━━━━━━━")
        self.log(f"[INFO] Total vulnerabilities : {total}")
        self.log(f"[INFO] Critical              : {crit}")
        self.log(f"[INFO] High                  : {high}")
        self.log(f"[INFO] Assets discovered     : "
                 f"{len(self.state['results']['assets'])}")