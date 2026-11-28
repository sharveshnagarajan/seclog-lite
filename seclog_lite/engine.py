"""Extended SSH security detection engine."""

from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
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


ISO_STAMP = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s")


def parse_timestamp(line, year):
    iso = ISO_STAMP.match(line)
    if iso:
        value = datetime.fromisoformat(iso[1].replace("Z", "+00:00"))
        if value.tzinfo is not None:
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        return value
    stamp = STAMP.match(line)
    if stamp:
        return datetime.strptime(f"{year} {stamp[1]}", "%Y %b %d %H:%M:%S")
    raise ValueError("Unsupported timestamp")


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

        if not match:
            continue

        try:
            ip = str(ipaddress.ip_address(match[4]))
            time = parse_timestamp(line, year)
        except (ValueError, OverflowError):
            continue

        events.append((
            time, match[1], match[3],
            ip, bool(match[2])
        ))

    failures = defaultdict(deque)
    accounts = defaultdict(deque)
    invalid_accounts = defaultdict(deque)
    source_counts = defaultdict(Counter)
    invalid_counts = defaultdict(Counter)
    duration = timedelta(seconds=window)

    def expire(queue, time, counts=None):
        while queue and time - queue[0][0] > duration:
            _, account = queue.popleft()
            if counts is not None:
                counts[account] -= 1
                if not counts[account]:
                    del counts[account]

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

        counts = source_counts[ip]
        invalid = bool(invalid)
        unknown_counts = invalid_counts[ip]
        expire(recent, time)
        expire(source, time, counts)
        expire(unknown, time, unknown_counts)

        if action == "Failed password":
            recent.append((time, user))

            previous = len(counts)
            source.append((time, user))
            counts[user] += 1
            distinct = len(counts)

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
                before = len(unknown_counts)
                unknown.append((time, user))
                unknown_counts[user] += 1
                after = len(unknown_counts)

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
