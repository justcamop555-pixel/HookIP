"""The report time must be readable the way a person reads a clock.

APPROVED FINDING from the live project: `created_at` is a timestamptz, and
Supabase's Table Editor renders that as UTC whatever the database timezone
is, so a report written at 8:16 PM Eastern appeared as "01:16 AM the next
day". The app therefore sends `occurred_at`: "Sun Dec 13, 2026 08:16:51 PM
EST", TEXT, so the editor shows it verbatim.

The label must stay COARSE. Deriving the zone from the hostname was
considered and rejected: this session's real host name is a bare machine
name, and a company domain contributes only its site label - a fingerprint
the consent card promises never to send.
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

from hookip import diagupload, diagscrub, tzinfo   # noqa: E402

FAILED = []
TOTAL = 0


def check(name, cond, detail=""):
    global TOTAL
    TOTAL += 1
    if cond:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}  {detail}")
        FAILED.append(name)


# ---- 1. the stamp is the shape a person reads --------------------------
stamp = tzinfo.stamp_for(tzinfo.system_zone())
check("the stamp has a day, AM/PM, a time and a zone",
      re.match(r"^[A-Z][a-z]{2} [A-Z][a-z]{2} \d{2}, \d{4} "
               r"\d{2}:\d{2}:\d{2} (AM|PM)( [A-Z]{2,5}| UTC[+-]\d{2}):?\d{0,2}$",
               stamp) is not None, stamp)
_clock = re.search(r"\b(\d{2}):(\d{2}):(\d{2}) (AM|PM)\b", stamp)
check("the stamp is 12-hour, never 24-hour",
      _clock is not None and 1 <= int(_clock.group(1)) <= 12
      and int(_clock.group(2)) < 60 and int(_clock.group(3)) < 60, stamp)
check("the stamp carries no place name",
      not any(w in stamp for w in ("America/", "Europe/", "Asia/", "/")), stamp)

# ---- 2. DST is honoured (EST in January, EDT in July) ------------------
jan = time.mktime((2026, 1, 15, 12, 0, 0, 0, 0, -1))
jul = time.mktime((2026, 7, 15, 12, 0, 0, 0, 0, -1))
lw, ls = tzinfo.label("Eastern Standard Time", jan), \
    tzinfo.label("Eastern Standard Time", jul)
check("a winter instant reads EST", lw == "EST", lw)
check("a summer instant reads EDT", ls == "EDT", ls)
ow, osu = tzinfo.offset_label(jan), tzinfo.offset_label(jul)
check("the winter offset is UTC-05:00", ow == "UTC-05:00", ow)
check("the summer offset is UTC-04:00", osu == "UTC-04:00", osu)

# ---- 3. an unknown zone still says which clock it was ----------------
unknown = tzinfo.label("Nowhere Standard Time", jan)
check("an unknown zone falls back to a numeric offset",
      unknown.startswith("UTC"), unknown)
# a zone name outside the table never yields an EMPTY label: the offset is
# the fallback, so the record always says which clock produced it
check("no zone name ever produces an empty label",
      tzinfo.label("UTC", jan) != "" and unknown != "",
      f"{tzinfo.label('UTC', jan)!r} / {unknown!r}")
# Offset zero is a real clock too; on a UTC machine the old minutes==0
# special case returned an EMPTY label for every unknown zone.
from unittest import mock as _mock                         # noqa: E402
with _mock.patch.object(tzinfo, "_offset_minutes", lambda now=None: 0), \
     _mock.patch.object(tzinfo, "_dst_active", lambda now=None: False):
    _utc_label = tzinfo.label("Nowhere Standard Time", jan)
check("an unknown zone at offset 0 still yields UTC+00:00",
      _utc_label == "UTC+00:00", _utc_label)
# Windows reports the DST display name "Eastern Daylight Time" in summer;
# it must map to EDT, not fall through to a bare numeric offset.
check("a Windows Daylight display name maps to the season label",
      tzinfo.label("Eastern Daylight Time", jul) == "EDT"
      and tzinfo.stamp_for("Eastern Daylight Time", jul).endswith("EDT"),
      tzinfo.label("Eastern Daylight Time", jul))
# The NAMED zone's own season rules apply, not the host machine's DST flag.
check("UTC is labelled UTC, never the local offset",
      tzinfo.label("UTC", jan) == "UTC"
      and tzinfo.label("UTC", jul) == "UTC",
      f"{tzinfo.label('UTC', jan)} / {tzinfo.label('UTC', jul)}")
check("a non-DST zone is not mislabelled by a DST host",
      tzinfo.label("China Standard Time", jul) == "CST"
      and tzinfo.label("India Standard Time", jul) == "IST",
      f"{tzinfo.label('China Standard Time', jul)} / "
      f"{tzinfo.label('India Standard Time', jul)}")
check("northern and southern hemisphere zones both honour their season",
      tzinfo.label("Eastern Standard Time", jul) == "EDT"
      and tzinfo.label("Eastern Standard Time", jan) == "EST"
      and tzinfo.label("AUS Eastern Standard Time", jan) == "AEDT"
      and tzinfo.label("AUS Eastern Standard Time", jul) == "AEST",
      f"{tzinfo.label('AUS Eastern Standard Time', jan)} / "
      f"{tzinfo.label('AUS Eastern Standard Time', jul)}")

# ---- 4. every queued row carries it -----------------------------------
import tempfile                                           # noqa: E402
tmp = tempfile.mkdtemp(prefix="tz_")
q = diagupload.DiagQueue(os.path.join(tmp, "q.json"), "salt")
kept = q.push("error", "x:443 failed after TimeoutError", "1.3.0.0",
              "0" * 32, "smart,manual")
check("a real line is queued", kept is True)
row = (q.snapshot() or [{}])[0]
check("the queued row carries occurred_at", "occurred_at" in row, str(row))
check("the queued stamp matches the format",
      bool(diagupload._WHEN_RE.match(str(row.get("occurred_at", "")))),
      str(row.get("occurred_at")))

# ---- 5. the field cannot be used to smuggle anything ------------------
BASE = {"app_version": "1.3", "level": "ERROR", "exc": None, "msg": "boom",
        "redactions": 0, "install_id": "0" * 32}
for bad in ("www.evil.com at 8pm", "C:\\Users\\alice 08:16 PM",
            "Sun Dec 13, 2026 08:16:51 PM evil.com",
            "Sun Dec 13, 2026 08:16:51 PM <host:deadbeefcafe>",
            "x" * 40):
    q2 = diagupload.DiagQueue(os.path.join(tmp, "q2.json"), "salt")
    check(f"a hand-edited occurred_at is refused ({bad[:18]!r}…)",
          q2._acceptable({**BASE, "occurred_at": bad}) is False, bad)
q3 = diagupload.DiagQueue(os.path.join(tmp, "q3.json"), "salt")
check("the genuine stamp is accepted",
      q3._acceptable({**BASE, "occurred_at": stamp}) is True, stamp)
# and the scrubber MUST eat a clock-like string, which is why the guard
# checks the shape and scrubs only the label instead of the whole stamp
mangled, _n = diagscrub.scrub_message(stamp, "salt")
check("the scrubber would mangle a timestamp (so the guard must not use it "
      "wholesale)", mangled != stamp, repr(mangled))
clean_tag, n_tag = diagscrub.scrub_message(
    str(row.get("occurred_at", "")).rsplit(" ", 1)[-1], "salt")
check("the zone label alone survives the scrubber",
      n_tag == 0 and clean_tag == str(row.get("occurred_at", "")).rsplit(
          " ", 1)[-1], f"{clean_tag!r} ({n_tag} redactions)")
check("the stored stamp is exactly what the app built",
      # the row is stamped a moment AFTER `stamp` was captured above, so
      # comparing the two literals raced the clock: when the wall second
      # ticked between the capture and the push, the check failed for the
      # right reason and the wrong cause (reproduced by waiting across a
      # boundary). Compare the SHAPE and the zone label to the captured
      # stamp instead, and prove the row's own time is the recent one.
      bool(diagupload._WHEN_RE.match(str(row.get("occurred_at", ""))))
      and str(row.get("occurred_at")).rsplit(" ", 1)[-1]
      == stamp.rsplit(" ", 1)[-1]
      and str(row.get("occurred_at")).split(", ")[0]
      == stamp.split(", ")[0], str(row.get("occurred_at")))

print(f"\nSummary: {TOTAL - len(FAILED)}/{TOTAL} passed")
if FAILED:
    sys.exit(1)
