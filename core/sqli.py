import requests
import time
import config


class SQLiScanner:
    def __init__(self, session=None, log_fn=None):
        self.session = session or requests.Session()
        self.session.headers.update({
            "User-Agent": config.USER_AGENT
        })
        self.log = log_fn or print

    def _send(self, method, url, params):
        try:
            kwargs = dict(
                timeout=config.SCAN_TIMEOUT,
                verify=False,
                allow_redirects=True
            )

            if method == "POST":
                return self.session.post(
                    url,
                    data=params,
                    **kwargs
                )

            return self.session.get(
                url,
                params=params,
                **kwargs
            )

        except Exception as e:
            self.log(f"[SQLi] Req error: {e}")
            return None

    def _check_error(self, text):
        lower = text.lower()

        for err in config.SQLI_ERRORS:
            if err in lower:
                return err

        return None

    def scan(self, target):
        url = target["url"]
        base_params = target["params"].copy()
        method = target.get("method", "GET").upper()
        findings = []

        # Get baseline response for comparison
        baseline = self._send(
            method,
            url,
            base_params
        )

        baseline_len = len(baseline.text) if baseline else 0

        for param_name in list(base_params.keys())[:config.MAX_PARAMS]:
            found = False

            for payload in config.SQLI_PAYLOADS:
                if found:
                    break

                test_params = base_params.copy()
                test_params[param_name] = payload

                time.sleep(config.REQUEST_DELAY)

                # Error-based SQL Injection
                resp = self._send(
                    method,
                    url,
                    test_params
                )

                if resp is None:
                    continue

                matched = self._check_error(resp.text)

                if matched:
                    findings.append({
                        "type": "SQL Injection",
                        "severity": "Critical",
                        "url": url,
                        "parameter": param_name,
                        "payload": payload,
                        "method": method,
                        "evidence": f"DB error: {matched}",
                        "description": (
                            f"SQL error in param '{param_name}' "
                            f"using payload: {payload[:40]}"
                        )
                    })

                    found = True
                    break

                # Boolean-based Blind SQL Injection
                true_params = base_params.copy()
                true_params[param_name] = "1' AND '1'='1"

                false_params = base_params.copy()
                false_params[param_name] = "1' AND '1'='2"

                r_true = self._send(
                    method,
                    url,
                    true_params
                )

                r_false = self._send(
                    method,
                    url,
                    false_params
                )

                if r_true and r_false:
                    diff = abs(
                        len(r_true.text) -
                        len(r_false.text)
                    )

                    if (
                        diff > 50
                        and len(r_true.text) != baseline_len
                    ):
                        findings.append({
                            "type": "SQL Injection (Boolean-based Blind)",
                            "severity": "Critical",
                            "url": url,
                            "parameter": param_name,
                            "payload": "Boolean: '1'='1 vs '1'='2",
                            "method": method,
                            "evidence": (
                                f"Response length diff: {diff} bytes"
                            ),
                            "description": (
                                f"Boolean-based blind SQLi in "
                                f"'{param_name}'. "
                                f"TRUE response: "
                                f"{len(r_true.text)}B, "
                                f"FALSE: "
                                f"{len(r_false.text)}B"
                            )
                        })

                        found = True
                        break

                # Time-based Blind SQL Injection
                if "SLEEP" in payload.upper():
                    start = time.time()

                    self._send(
                        method,
                        url,
                        test_params
                    )

                    elapsed = time.time() - start

                    if elapsed >= 2.8:
                        findings.append({
                            "type": "SQL Injection (Time-based Blind)",
                            "severity": "Critical",
                            "url": url,
                            "parameter": param_name,
                            "payload": payload,
                            "method": method,
                            "evidence": (
                                f"Response delayed "
                                f"{elapsed:.1f}s"
                            ),
                            "description": (
                                f"Time-based blind SQLi in "
                                f"'{param_name}'. "
                                f"Delay: {elapsed:.1f}s "
                                f"with SLEEP payload."
                            )
                        })

                        found = True
                        break

        return findings