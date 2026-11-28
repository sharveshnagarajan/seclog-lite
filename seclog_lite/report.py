"""Standalone HTML security reports."""

from collections import Counter
from datetime import datetime, timezone
from html import escape


def generate_html(alerts):
    alerts = list(alerts)
    severity = Counter(a["severity"] for a in alerts)
    rules = Counter(a["rule"] for a in alerts)
    unique_ips = len({a["ip"] for a in alerts})

    def safe(value):
        return escape(str(value), quote=True)

    rows = "".join(
        "<tr>"
        + "".join(
            f"<td>{safe(a.get(key, ''))}</td>"
            for key in (
                "timestamp", "ip", "user",
                "severity", "rule", "mitre", "count"
            )
        )
        + "</tr>"
        for a in alerts
    )

    breakdown = "".join(
        f"<li>{safe(rule.replace('_', ' '))}: {count}</li>"
        for rule, count in rules.most_common()
    )

    generated = datetime.now(timezone.utc).isoformat()

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport"
content="width=device-width, initial-scale=1">
<title>SecLog Lite Security Report</title>
<style>
* {{ box-sizing: border-box; }}
body {{
    background: #0b1220;
    color: #e2e8f0;
    font-family: system-ui, sans-serif;
    margin: 0;
    padding: 32px;
}}
main {{ max-width: 1200px; margin: auto; }}
h1 {{ color: #38bdf8; }}
.subtitle {{ color: #94a3b8; }}
.cards {{
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(180px, 1fr));
    gap: 16px;
    margin: 28px 0;
}}
.card, section {{
    background: #172235;
    padding: 22px;
    border-radius: 12px;
    margin-bottom: 20px;
}}
.number {{
    font-size: 36px;
    font-weight: bold;
    margin-top: 10px;
}}
.high {{ color: #f87171; }}
.medium {{ color: #fbbf24; }}
.blue {{ color: #38bdf8; }}
.purple {{ color: #a78bfa; }}
.table-wrap {{ overflow-x: auto; }}
table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 14px;
}}
td, th {{
    text-align: left;
    padding: 12px;
    border-bottom: 1px solid #334155;
}}
th {{ color: #38bdf8; }}
footer {{
    color: #94a3b8;
    text-align: center;
    margin-top: 30px;
}}
</style>
</head>
<body>
<main>
<h1>SecLog Lite</h1>
<p class="subtitle">Security Intelligence Report</p>
<p class="subtitle">Generated: {safe(generated)}</p>

<div class="cards">
<div class="card">Total alerts
<div class="number blue">{len(alerts)}</div></div>
<div class="card">High severity
<div class="number high">{severity["high"]}</div></div>
<div class="card">Medium severity
<div class="number medium">{severity["medium"]}</div></div>
<div class="card">Suspicious IPs
<div class="number purple">{unique_ips}</div></div>
</div>

<section>
<h2>Threat Distribution</h2>
<ul>{breakdown or "<li>No alerts detected</li>"}</ul>
</section>

<section>
<h2>Security Events</h2>
<div class="table-wrap">
<table>
<thead><tr>
<th>Timestamp</th><th>IP Address</th>
<th>Account</th><th>Severity</th>
<th>Detection Rule</th><th>MITRE ATT&amp;CK</th>
<th>Count</th>
</tr></thead>
<tbody>{rows}</tbody>
</table>
</div>
</section>

<footer>
SecLog Lite | Offline Security Analytics
<p>Alerts are heuristic indicators, not confirmed attacks.</p>
</footer>
</main>
</body>
</html>"""
