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
    # UTC is a real zone name (not just an unknown fallback); without these
    # entries label("UTC") inherited the local machine offset.
    "UTC": ("UTC", "UTC+00:00"),
    "Coordinated Universal Time": ("UTC", "UTC+00:00"),
}

# Which named zones actually observe DST. The host machine's DST flag must
# not turn China Standard Time into US "CDT" or an Australian zone into the
# wrong hemisphere. US/EU/AU/NZ follow their standard seasonal rules.
_US_DST_ZONES = frozenset({
    "Eastern Standard Time", "Central Standard Time",
    "Mountain Standard Time", "Pacific Standard Time",
    "Alaskan Standard Time",
})
_EU_DST_ZONES = frozenset({
    "GMT Standard Time", "W. Europe Standard Time",
    "Romance Standard Time", "Central Europe Standard Time",
    "E. Europe Standard Time", "FLE Standard Time",
})
_AU_DST_ZONES = frozenset({"AUS Eastern Standard Time"})
_NZ_DST_ZONES = frozenset({"New Zealand Standard Time"})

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


def _zone_key(zone_name: str) -> str:
    """Canonical standard-time table key for a Windows/display zone name."""
    name = str(zone_name or "")
    if name in _TZ_WINTER:
        return name
    if " Daylight " in name:
        alt = name.replace(" Daylight ", " Standard ")
        if alt in _TZ_WINTER:
            return alt
    return ""


def _winter_base(zone_name: str) -> str:
    """Base abbreviation for a winter/standard zone name.

    Windows exposes "Eastern Daylight Time" from time.tzname[1] in summer,
    which is not a key in the table; map its display form back to the
    standard key so the season label (EDT) still wins over a bare offset.
    """
    key = _zone_key(zone_name)
    return _TZ_WINTER[key][0] if key else ""


def _nth_sunday(year: int, month: int, nth: int) -> int:
    """Day-of-month of the nth Sunday (nth=-1 for the last) in a month."""
    import datetime as _dt
    if nth == -1:
        if month == 12:
            nxt = _dt.date(year + 1, 1, 1)
        else:
            nxt = _dt.date(year, month + 1, 1)
        last = nxt - _dt.timedelta(days=1)
        return last.day - ((last.weekday() - 6) % 7)
    first = _dt.date(year, month, 1)
    return 1 + ((6 - first.weekday()) % 7) + 7 * (nth - 1)


def _utc_at(year: int, month: int, day: int, hour: int,
            offset_minutes: int):
    """UTC instant of a local wall-clock time at UTC offset `offset_minutes`."""
    import datetime as _dt
    return (_dt.datetime(year, month, day, hour, tzinfo=_dt.timezone.utc)
            - _dt.timedelta(minutes=offset_minutes))


def _parse_offset_minutes(label: str) -> int:
    s = str(label or "")
    if not s.startswith("UTC") or len(s) < 8:
        return 0
    try:
        sign = -1 if s[3] == "-" else 1
        hh, mm = s[4:].split(":", 1)
        return sign * (int(hh) * 60 + int(mm))
    except (ValueError, IndexError):
        return 0


def _zone_dst_active(zone_name: str, now=None) -> bool:
    """Whether the NAMED zone observes DST at `now` (not the host's flag)."""
    key = _zone_key(zone_name)
    if key not in (_US_DST_ZONES | _EU_DST_ZONES
                   | _AU_DST_ZONES | _NZ_DST_ZONES):
        return False
    try:
        import datetime as _dt
        ts = time.time() if now is None else float(now)
        dt = _dt.datetime.fromtimestamp(ts, _dt.timezone.utc)
        y = dt.year
        std = _parse_offset_minutes(_TZ_WINTER[key][1])
        if key in _US_DST_ZONES:
            start = _utc_at(y, 3, _nth_sunday(y, 3, 2), 2, std)
            end = _utc_at(y, 11, _nth_sunday(y, 11, 1), 2, std + 60)
            return start <= dt < end
        if key in _EU_DST_ZONES:
            start = _utc_at(y, 3, _nth_sunday(y, 3, -1), 1, 0)
            end = _utc_at(y, 10, _nth_sunday(y, 10, -1), 1, 0)
            return start <= dt < end
        if key in _AU_DST_ZONES:
            start = _utc_at(y, 10, _nth_sunday(y, 10, 1), 2, std)
            end = _utc_at(y, 4, _nth_sunday(y, 4, 1), 3, std + 60)
            return dt >= start or dt < end
        # New Zealand: southern hemisphere, Sep-Apr.
        start = _utc_at(y, 9, _nth_sunday(y, 9, -1), 2, std)
        end = _utc_at(y, 4, _nth_sunday(y, 4, 1), 3, std + 60)
        return dt >= start or dt < end
    except (OverflowError, OSError, ValueError, TypeError):
        return False


def _label_py(zone_name: str = "", now=None) -> str:
    minutes = _offset_minutes(now)
    base = _winter_base(zone_name)
    if base:
        if _zone_dst_active(zone_name, now):
            return _DST_LABEL.get(base, base)
        return base
    # Unknown name: a pure offset label, e.g. "UTC+05:30".
    # Offset zero is a real clock too (UTC itself), never an empty label.
    return _fmt_offset(minutes)


def label(zone_name: str = "", now=None) -> str:
    """The coarse season label ("EST"/"EDT"), never a place.

    An unknown zone name yields a numeric label derived from the offset, so
    the record always says which clock produced it without naming a city.
    Rust serves the table/format when available; the Python rule remains."""
    minutes = _offset_minutes(now)
    dst = _zone_dst_active(zone_name, now)
    try:
        from . import rustcore
        if rustcore.available():
            got = rustcore.tzinfo_label(str(zone_name or ""), bool(dst),
                                        minutes)
            if isinstance(got, str):
                return got
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return _label_py(zone_name, now)


def offset_label(now=None) -> str:
    """The offset written the coarse way: "UTC-05:00"."""
    minutes = _offset_minutes(now)
    try:
        from . import rustcore
        if rustcore.available():
            got = rustcore.tzinfo_fmt_offset(minutes)
            if isinstance(got, str):
                return got
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return _fmt_offset(minutes)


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
        name = time.tzname[1] if _dst_active() else time.tzname[0]
        if _winter_base(name):
            alt = name.replace(" Daylight ", " Standard ")
            if alt in _TZ_WINTER:
                return alt
        return name
    except Exception:      # noqa: BLE001
        return ""


# NOTE: there is deliberately NO "derive the zone from the hostname" helper.
# It was considered and REJECTED: this session's real host name is a bare
# machine name ("DESKTOP-0946146"), and a dotted company host contributes
# only its site label - a fingerprint the consent card promises not to send.
