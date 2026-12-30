from datetime import datetime
import csv
import io
import config


class Reporter:
    def __init__(self, state):
        self.state = state
        self.vulns = state["results"]["vulnerabilities"]
        self.assets = state["results"]["assets"]
        self.target = state.get("target", "N/A")
        self.start_time = state.get("start_time", "N/A")
        self.now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _severity_color(self, sev):
        return {"Critical": "#dc3545", "High": "#fd7e14",
                "Medium": "#ffc107", "Low": "#28a745"}.get(sev, "#6c757d")

    def generate_html(self):
        critical = [v for v in self.vulns if v["severity"] == "Critical"]
        high = [v for v in self.vulns if v["severity"] == "High"]
        medium = [v for v in self.vulns if v["severity"] == "Medium"]
        low = [v for v in self.vulns if v["severity"] == "Low"]

        rows = ""
        for v in self.vulns:
            color = self._severity_color(v["severity"])
            rows += f"""
            <tr>
                <td><span style="color:{color};font-weight:bold">{v['severity']}</span></td>
                <td>{v['type']}</td>
                <td style="font-size:12px">{v['url'][:80]}</td>
                <td><code>{v['parameter']}</code></td>
                <td><code style="font-size:11px">{v['payload'][:50]}</code></td>
                <td style="font-size:12px">{v['description'][:120]}</td>
            </tr>"""

        return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">
<title>AutoVulnX Report</title>
<style>
  body{{font-family:Arial,sans-serif;margin:0;padding:20px;background:#f5f5f5;color:#333}}
  .header{{background:#1a1a2e;color:#fff;padding:30px;border-radius:8px;margin-bottom:20px}}
  .header h1{{margin:0;font-size:28px}}
  .header p{{margin:5px 0;color:#aaa;font-size:14px}}
  .stats{{display:grid;grid-template-columns:repeat(4,1fr);gap:15px;margin-bottom:20px}}
  .stat{{background:#fff;padding:20px;border-radius:8px;text-align:center;border-left:4px solid}}
  .stat.critical{{border-color:#dc3545}}
  .stat.high{{border-color:#fd7e14}}
  .stat.medium{{border-color:#ffc107}}
  .stat.low{{border-color:#28a745}}
  .stat h2{{margin:0;font-size:32px}}
  .stat p{{margin:5px 0;font-size:14px;color:#666}}
  table{{width:100%;border-collapse:collapse;background:#fff;border-radius:8px;overflow:hidden}}
  th{{background:#1a1a2e;color:#fff;padding:12px;text-align:left;font-size:13px}}
  td{{padding:10px 12px;border-bottom:1px solid #eee;font-size:13px;vertical-align:top}}
  tr:hover{{background:#f9f9f9}}
  code{{background:#f0f0f0;padding:2px 5px;border-radius:3px;font-size:11px}}
  .section-title{{margin:20px 0 10px;font-size:18px;font-weight:bold;color:#1a1a2e}}
</style></head><body>
<div class="header">
  <h1>AutoVulnX — Vulnerability Report</h1>
  <p>Target: {self.target}</p>
  <p>Scan Started: {self.start_time} | Report Generated: {self.now}</p>
  <p>Total Vulnerabilities: <strong>{len(self.vulns)}</strong> | Assets Discovered: <strong>{len(self.assets)}</strong></p>
</div>
<div class="stats">
  <div class="stat critical"><h2>{len(critical)}</h2><p>Critical</p></div>
  <div class="stat high"><h2>{len(high)}</h2><p>High</p></div>
  <div class="stat medium"><h2>{len(medium)}</h2><p>Medium</p></div>
  <div class="stat low"><h2>{len(low)}</h2><p>Low</p></div>
</div>
<div class="section-title">Vulnerability Details</div>
<table>
  <thead><tr>
    <th>Severity</th><th>Type</th><th>URL</th>
    <th>Parameter</th><th>Payload</th><th>Description</th>
  </tr></thead>
  <tbody>{rows}</tbody>
</table>
</body></html>"""

    def generate_txt(self):
        lines = [
            "=" * 60,
            "AutoVulnX — Vulnerability Report",
            "=" * 60,
            f"Target:    {self.target}",
            f"Started:   {self.start_time}",
            f"Generated: {self.now}",
            f"Total Vulns: {len(self.vulns)}",
            f"Assets: {len(self.assets)}",
            "=" * 60, ""
        ]
        for i, v in enumerate(self.vulns, 1):
            lines += [
                f"[{i}] {v['type']} — {v['severity']}",
                f"  URL:       {v['url']}",
                f"  Parameter: {v['parameter']}",
                f"  Method:    {v['method']}",
                f"  Payload:   {v['payload']}",
                f"  Evidence:  {v['evidence']}",
                f"  Detail:    {v['description']}", ""
            ]
        return "\n".join(lines)

    def generate_csv(self):
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=[
            "type", "severity", "url", "parameter",
            "method", "payload", "evidence", "description"
        ])
        writer.writeheader()
        for v in self.vulns:
            writer.writerow({k: v.get(k, "") for k in writer.fieldnames})
        return output.getvalue()

    def generate_pdf(self, output_path):
        try:
            from weasyprint import HTML
            html = self.generate_html()
            HTML(string=html).write_pdf(output_path)
        except ImportError:
            # Fallback: save HTML as PDF placeholder
            with open(output_path, "wb") as f:
                f.write(b"%PDF-1.4 (Install weasyprint for proper PDF)")