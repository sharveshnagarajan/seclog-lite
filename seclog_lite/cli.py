from seclog_lite.report import generate_html
from seclog_lite.engine import analyze_extended
import argparse
import csv
import ipaddress
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

PATTERN = re.compile(r'\b(Failed password|Accepted password|Accepted publickey) for (?:invalid user )?(\S+) from (\S+) port \d+')
STAMP = re.compile(r'^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s')

def analyze(lines, threshold=5, window=300, year=None):
    year = year or datetime.now().year
    events = []
    for line in lines:
        match = PATTERN.search(line)
        stamp = STAMP.match(line)
        if not match or not stamp or not re.search(r'\bsshd(?:\[\d+\])?:', line):
            continue
        try:
            ip = str(ipaddress.ip_address(match[3]))
            time = datetime.strptime(f'{year} {stamp[1]}', '%Y %b %d %H:%M:%S')
        except ValueError:
            continue
        events.append((time, match[1], match[2], ip))
    failures = defaultdict(list)
    alerts = []
    for time, action, user, ip in sorted(events):
        recent = failures[ip]
        recent[:] = [t for t in recent if time-t <= timedelta(seconds=window)]
        if action == 'Failed password':
            recent.append(time)
            if len(recent) == threshold:
                alerts.append(dict(timestamp=time.isoformat(), ip=ip, user=user, severity='medium', rule='repeated_ssh_failures', mitre='T1110', count=len(recent)))
        elif len(recent) >= threshold:
            alerts.append(dict(timestamp=time.isoformat(), ip=ip, user=user, severity='high', rule='success_after_failures', mitre='T1110', count=len(recent)))
            recent.clear()
    return alerts

def main():
    p = argparse.ArgumentParser(description='Analyze authorized SSH authentication logs offline')
    p.add_argument('file', help='Log file path, or - for standard input')
    p.add_argument('--threshold', type=int, default=5)
    p.add_argument('--window', type=int, default=300)
    p.add_argument('--year', type=int, default=datetime.now().year)
    p.add_argument('--format', choices=['text','json','csv','html'], default='text')
    p.add_argument('--spray-threshold', type=int, default=5,
                   help='Distinct accounts required for a spraying alert')
    a = p.parse_args()
    if a.spray_threshold < 1:
        p.error('spray threshold must be positive')
    if a.threshold < 1 or a.window < 1 or not 1 <= a.year <= 9999:
        p.error('threshold, window and year must be positive and year must be <= 9999')
    try:
        from contextlib import nullcontext
        with (nullcontext(sys.stdin) if a.file == '-' else open(a.file, encoding='utf-8', errors='replace')) as f:
            alerts = analyze_extended(
                f, threshold=a.threshold,
                window=a.window,
                spray_threshold=a.spray_threshold,
                year=a.year
            )
    except OSError as e:
        p.exit(1, f'{e}\n')
    if a.format == 'html':
        print(generate_html(alerts))
    elif a.format == 'json':
        print(json.dumps(alerts, indent=2))
    elif a.format == 'csv':
        w = csv.DictWriter(sys.stdout, fieldnames=['timestamp','ip','user','severity','rule','mitre','count'])
        w.writeheader(); w.writerows(alerts)
    else:
        for alert in alerts:
            print('{timestamp} {severity} {ip} {rule} ({count} failures)'.format(**alert))
        print(f'{len(alerts)} alert(s)')

if __name__ == '__main__':
    main()
