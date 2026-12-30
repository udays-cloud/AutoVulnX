import requests
import time
import config


class XSSScanner:
    def __init__(self, session=None, log_fn=None):
        self.session = session or requests.Session()
        self.session.headers.update({"User-Agent": config.USER_AGENT})
        self.log = log_fn or print

    def _send(self, method, url, params):
        try:
            if method == "POST":
                resp = self.session.post(
                    url, data=params, timeout=config.SCAN_TIMEOUT,
                    verify=False, allow_redirects=True
                )
            else:
                resp = self.session.get(
                    url, params=params, timeout=config.SCAN_TIMEOUT,
                    verify=False, allow_redirects=True
                )
            return resp
        except Exception as e:
            self.log(f"[XSS] Request error: {e}")
            return None

    def scan(self, target):
        url = target["url"]
        base_params = target["params"].copy()
        method = target.get("method", "GET").upper()
        findings = []

        for param_name in list(base_params.keys())[:config.MAX_PARAMS]:
            for payload in config.XSS_PAYLOADS:
                test_params = base_params.copy()
                test_params[param_name] = payload
                time.sleep(config.REQUEST_DELAY)

                resp = self._send(method, url, test_params)
                if resp is None:
                    continue

                # Check if payload is reflected in response
                if payload in resp.text or payload.lower() in resp.text.lower():
                    finding = {
                        "type": "Cross-Site Scripting (XSS)",
                        "severity": "High",
                        "url": url,
                        "parameter": param_name,
                        "payload": payload,
                        "method": method,
                        "evidence": f"Payload reflected in response",
                        "description": (
                            f"Reflected XSS in parameter '{param_name}' "
                            f"at {url}. Payload was echoed back unencoded."
                        )
                    }
                    findings.append(finding)
                    self.log(
                        f"[XSS][FOUND] {url} | param={param_name} | "
                        f"payload={payload[:40]}"
                    )
                    break  # One per param

        return findings