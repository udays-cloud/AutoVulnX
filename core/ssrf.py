import requests
import time
import config


class SSRFScanner:
    def __init__(self, session=None, log_fn=None):
        self.session = session or requests.Session()
        self.session.headers.update({"User-Agent": config.USER_AGENT})
        self.log = log_fn or print

    def _send(self, method, url, params):
        try:
            if method == "POST":
                resp = self.session.post(
                    url, data=params, timeout=config.SCAN_TIMEOUT,
                    verify=False, allow_redirects=False
                )
            else:
                resp = self.session.get(
                    url, params=params, timeout=config.SCAN_TIMEOUT,
                    verify=False, allow_redirects=False
                )
            return resp
        except Exception as e:
            return None

    def _check_response(self, resp):
        if resp is None:
            return None
        text = resp.text.lower()
        for indicator in config.SSRF_INDICATORS:
            if indicator.lower() in text:
                return indicator
        # Check for unusual redirect to internal
        if resp.status_code in (301, 302, 307, 308):
            loc = resp.headers.get("Location", "")
            if any(x in loc for x in ["127.0.0.1", "localhost", "169.254"]):
                return f"Redirect to internal: {loc}"
        return None

    def scan(self, target):
        url = target["url"]
        base_params = target["params"].copy()
        method = target.get("method", "GET").upper()
        findings = []

        # Only test params that look URL-like
        url_like_keys = [
            k for k in base_params
            if any(hint in k.lower() for hint in [
                "url", "uri", "path", "redirect", "return",
                "next", "callback", "link", "src", "dest",
                "target", "host", "proxy", "image", "file",
                "load", "fetch", "resource", "endpoint"
            ])
        ]

        # If no obvious URL params, test all
        test_params = url_like_keys if url_like_keys else list(base_params.keys())

        for param_name in test_params[:config.MAX_PARAMS]:
            for payload in config.SSRF_PAYLOADS:
                test_p = base_params.copy()
                test_p[param_name] = payload
                time.sleep(config.REQUEST_DELAY)

                resp = self._send(method, url, test_p)
                indicator = self._check_response(resp)
                if indicator:
                    finding = {
                        "type": "Server-Side Request Forgery (SSRF)",
                        "severity": "High",
                        "url": url,
                        "parameter": param_name,
                        "payload": payload,
                        "method": method,
                        "evidence": indicator,
                        "description": (
                            f"Possible SSRF in parameter '{param_name}' "
                            f"at {url}. Server fetched internal resource. "
                            f"Evidence: {indicator}"
                        )
                    }
                    findings.append(finding)
                    self.log(
                        f"[SSRF][FOUND] {url} | param={param_name} | "
                        f"payload={payload}"
                    )
                    break

        return findings