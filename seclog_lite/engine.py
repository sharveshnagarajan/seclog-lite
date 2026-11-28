"""Extended SSH security detection engine."""

from collections import defaultdict, deque
from datetime import datetime, timedelta
import ipaddress
import re

PATTERN = re.compile(
    r'\bsshd(?:\[\d+\])?:\s+'
    r'(Failed password|Accepted password|Accepted publickey)'
    r' for (invalid user )?(\S+) from (\S+) port \d+'
)

STAMP = re.compile(
    r'^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s'
)


def analyze_extended(
    lines, threshold=5, window=300,
    spray_threshold=5, year=None
):
    if min(threshold, window, spray_threshold) < 1:
        raise ValueError("Thresholds and window must be positive")

    year = year or datetime.now().year
    events = []
    alerts = []

    for line in lines:
        match = PATTERN.search(line)
        stamp = STAMP.match(line)

        if not match or not stamp:
            continue

        try:
            ip = str(ipaddress.ip_address(match[4]))
            time = datetime.strptime(
                f"{year} {stamp[1]}",
                "%Y %b %d %H:%M:%S"
            )
        except ValueError:
            continue

        events.append((
            time, match[1], match[3],
            ip, bool(match[2])
        ))

    failures = defaultdict(deque)
    accounts = defaultdict(deque)
    invalid_accounts = defaultdict(deque)
    duration = timedelta(seconds=window)

    def expire(queue, time):
        while queue and time - queue[0][0] > duration:
            queue.popleft()

    def emit(time, ip, user, severity, rule, mitre, count):
        alerts.append({
            "timestamp": time.isoformat(),
            "ip": ip,
            "user": user,
            "severity": severity,
            "rule": rule,
            "mitre": mitre,
            "count": count
        })

    for time, action, user, ip, invalid in sorted(
        events, key=lambda event: event[0]
    ):
        recent = failures[(ip, user)]
        source = accounts[ip]
        unknown = invalid_accounts[ip]

        for queue in (recent, source, unknown):
            expire(queue, time)

        if action == "Failed password":
            recent.append((time, user))

            previous = len({u for _, u in source})
            source.append((time, user))
            distinct = len({u for _, u in source})

            if len(recent) == threshold:
                emit(
                    time, ip, user, "medium",
                    "repeated_ssh_failures",
                    "T1110.001", len(recent)
                )

            if previous < spray_threshold <= distinct:
                emit(
                    time, ip, user, "high",
                    "possible_password_spraying",
                    "T1110.003", distinct
                )

            if invalid:
                before = len({u for _, u in unknown})
                unknown.append((time, user))
                after = len({u for _, u in unknown})

                if before < spray_threshold <= after:
                    emit(
                        time, ip, user, "medium",
                        "invalid_account_probing",
                        "T1110", after
                    )

        else:
            if len(recent) >= threshold:
                emit(
                    time, ip, user, "high",
                    "success_after_failures",
                    "T1110.001", len(recent)
                )
            recent.clear()

    return alerts
