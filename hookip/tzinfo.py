"""A short, human-readable timezone label that leaks nothing.

WHY THIS EXISTS
    Supabase's Table Editor renders a `timestamptz` as UTC (it says
    "UTC" in the column header) whatever the database timezone is set to,
    so the owner of the project could never read a report time in their own
    AM/PM form without running a query. HookIP therefore sends its OWN
    wall-clock string once per report.

WHY NOT JUST SEND THE IANA NAME
    The obvious label is the zone name, and the most useful name is often
    the HOSTNAME-derived one ("ny.corp.example.com" -> "ny"). That is a
    fingerprint: this session's real hostname is a bare machine name with
    no dot at all, and "ny" from a company domain still narrows the
    machine to one site. `label_from_host` deliberately refuses to do it.

WHAT IS SENT INSTEAD
    A coarse numeric offset ("UTC-05:00") plus the SEASON ("EST"). Two
    machines share a token only if they share a clock, so nothing in the
    record can group, locate or identify one user's PC - which is the
    promise the consent card makes.
"""
from __future__ import annotations

import time

# Windows zone names ("Eastern Standard Time") never carry an offset, so
# the winter offset is listed here; DST is detected at runtime and changes
# the LABEL (EST -> EDT) while the offset comes from the system.
_TZ_WINTER = {
    "Eastern Standard Time": ("EST", "UTC-05:00"),
    "Central Standard Time": ("CST", "UTC-06:00"),
    "Mountain Standard Time": ("MST", "UTC-07:00"),
    "Pacific Standard Time": ("PST", "UTC-08:00"),
    "Alaskan Standard Time": ("AKST", "UTC-09:00"),
    "Hawaiian Standard Time": ("HST", "UTC-10:00"),
    "GMT Standard Time": ("GMT", "UTC+00:00"),
    "W. Europe Standard Time": ("CET", "UTC+01:00"),
    "Romance Standard Time": ("CET", "UTC+01:00"),
    "Central Europe Standard Time": ("CET", "UTC+01:00"),
    "E. Europe Standard Time": ("EET", "UTC+02:00"),
    "FLE Standard Time": ("EET", "UTC+02:00"),
    "Turkey Standard Time": ("TRT", "UTC+03:00"),
    "Russian Standard Time": ("MSK", "UTC+03:00"),
    "Arab Standard Time": ("AST", "UTC+03:00"),
    "Arabian Standard Time": ("GST", "UTC+04:00"),
    "India Standard Time": ("IST", "UTC+05:30"),
    "China Standard Time": ("CST", "UTC+08:00"),
    "Singapore Standard Time": ("SGT", "UTC+08:00"),
    "Tokyo Standard Time": ("JST", "UTC+09:00"),
    "Korea Standard Time": ("KST", "UTC+09:00"),
    "AUS Eastern Standard Time": ("AEST", "UTC+10:00"),
    "New Zealand Standard Time": ("NZST", "UTC+12:00"),
}

# US/EU abbreviations whose DST form differs from the winter one
_DST_LABEL = {
    "EST": "EDT", "CST": "CDT", "MST": "MDT", "PST": "PDT",
    "AKST": "AKDT", "HST": "HST",
    "GMT": "BST", "CET": "CEST", "EET": "EEST",
    "AEST": "AEDT", "NZST": "NZDT",
}


def _offset_minutes(now=None) -> int:
    """Local UTC offset in minutes, DST included, for `now`."""
    ts = time.time() if now is None else float(now)
    try:
        return int(-(time.altzone if time.localtime(ts).tm_isdst > 0
                     else time.timezone) // 60)
    except (AttributeError, ValueError, OverflowError):
        return 0


def _fmt_offset(minutes: int) -> str:
    sign = "+" if minutes >= 0 else "-"
    m = abs(int(minutes))
    return f"UTC{sign}{m // 60:02d}:{m % 60:02d}"


def _dst_active(now=None) -> bool:
    ts = time.time() if now is None else float(now)
    try:
        return time.localtime(ts).tm_isdst > 0
    except (ValueError, OverflowError):
        return False


def label(zone_name: str = "", now=None) -> str:
    """The coarse season label ("EST"/"EDT"), never a place.

    An unknown zone name yields a numeric label derived from the offset, so
    the record always says which clock produced it without naming a city.
    """
    minutes = _offset_minutes(now)
    base = _TZ_WINTER.get(str(zone_name or ""), ("", ""))[0]
    if base:
        if _dst_active(now):
            return _DST_LABEL.get(base, base)
        return base
    # Unknown name: a pure offset label, e.g. "UTC+05:30"
    return "" if minutes == 0 else _fmt_offset(minutes)


def offset_label(now=None) -> str:
    """The offset written the coarse way: "UTC-05:00"."""
    return _fmt_offset(_offset_minutes(now))


def local_when(now=None) -> str:
    """One row's timestamp, in the form a person reads: "Sun Dec 13, 2026
    08:16:51 PM EDT".

    Stored as TEXT on purpose: the Table Editor shows a text column
    verbatim, while a timestamp column is re-rendered as UTC.
    """
    ts = time.time() if now is None else float(now)
    stamp = time.strftime("%a %b %d, %Y %I:%M:%S %p", time.localtime(ts))
    tag = label(time.tzname[1] if _dst_active(ts) else time.tzname[0], ts)
    return f"{stamp} {tag}".strip()


def stamp_for(zone_name: str = "", now=None) -> str:
    """`local_when` with an explicit zone name (Windows tzname differs)."""
    ts = time.time() if now is None else float(now)
    stamp = time.strftime("%a %b %d, %Y %I:%M:%S %p", time.localtime(ts))
    tag = label(zone_name, ts)
    return f"{stamp} {tag}".strip()


def system_zone() -> str:
    """The Windows zone name this process runs under, or "" if unknown."""
    try:
        return time.tzname[1] if _dst_active() else time.tzname[0]
    except Exception:      # noqa: BLE001
        return ""


# NOTE: there is deliberately NO "derive the zone from the hostname" helper.
# It was considered and REJECTED: this session's real host name is a bare
# machine name ("DESKTOP-0946146"), and a dotted company host contributes
# only its site label - a fingerprint the consent card promises not to send.
