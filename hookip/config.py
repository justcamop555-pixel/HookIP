"""Settings persistence for HookIP.

Default: %LOCALAPPDATA%\\HookIP\\settings.json; opt-in portable mode
(HookIP.portable beside the exe) keeps settings/logs in that folder."""
import json
import os
import stat
import threading
import sys
import time

from . import APP_NAME
from . import dataguard


PORTABLE = False
PORTABLE_FALLBACK = ""      # non-empty: marker found but its folder unusable


def _portable_dirs():
    """Directories that may hold the opt-in HookIP.portable marker.

    Prefer the real frozen EXE, not argv[0]: a shortcut/association or a
    launcher can pass a different argv[0], and the marker lives beside the
    executable users actually copied. Source runs keep argv[0] (the script).
    """
    out = []
    try:
        if getattr(sys, "frozen", False):
            exe = os.path.abspath(sys.executable or "")
            if exe:
                out.append(os.path.dirname(exe))
    except OSError:
        pass
    try:
        arg = os.path.abspath(sys.argv[0] or "")
        d = os.path.dirname(arg) if arg else ""
        if d and d not in out:
            out.append(d)
    except OSError:
        pass
    return out


def _writable_dir(path):
    """True when a tiny file can actually be created (ACL-aware, unlike
    os.access on Windows). Never leaves the probe behind."""
    probe = None
    try:
        # Lazy: importing tempfile (and its shutil dependency) at module
        # level made every launch pay for a deferred-import regression.
        import tempfile
        fd, probe = tempfile.mkstemp(prefix=".hookip-write-", dir=path)
        os.close(fd)
        return True
    except OSError:
        return False
    finally:
        if probe:
            try:
                os.remove(probe)
            except OSError:
                pass


def _detect_app_dir():
    r"""Data folder. Default: %LOCALAPPDATA%\HookIP.

    PORTABLE MODE: a file named HookIP.portable sitting NEXT TO THE EXE
    switches the data folder to the exe's own directory — USB-stick
    usage where settings, logs and the crash backup travel with the
    stick and nothing touches the user profile. Opt-in via the marker
    (auto-detecting a writable exe dir would silently move EXISTING
    users' settings and break their backups).

    STRONG FALLBACK: a read-only/Program-Files exe dir with a marker (a
    copied folder without write permission) falls back to LOCALAPPDATA
    instead of failing every save. PORTABLE_FALLBACK explains why.
    """
    global PORTABLE, PORTABLE_FALLBACK
    PORTABLE = False
    PORTABLE_FALLBACK = ""
    for exe_dir in _portable_dirs():
        try:
            if not os.path.isfile(os.path.join(exe_dir, "HookIP.portable")):
                continue
            if _writable_dir(exe_dir):
                PORTABLE = True
                return exe_dir
            PORTABLE_FALLBACK = (
                f"portable marker found in {exe_dir}, but that folder is "
                "not writable; using LOCALAPPDATA instead")
        except OSError:
            continue
    return os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
                        APP_NAME)


APP_DIR = _detect_app_dir()
SETTINGS_PATH = os.path.join(APP_DIR, "settings.json")

DEFAULTS = {
    "port": 8890,
    "fragment_size": 2,
    "strategy": "smart",          # smart | chunk | random
    "doh_enabled": True,
    "verbose": False,
    "proxy_mode": "manual",       # manual | pac | both
    "excluded": ["localhost", "*.local", "*.lan", "127.0.0.1"],
    "remember": True,
    "fullscreen_allowed": False,   # maximize / fullscreen of the main
                                   # window (off = fixed-size frame)
    "minimize_to_tray": True,
    "start_with_windows": False,  # HKCU Run-key autostart (Settings → Startup)
    "pac_token": "",              # stable PAC URL token (generated once)
    "upstream_proxy": "",         # network's own mandatory proxy (restricted Wi-Fi), "" = none
    "auto_moving_proxy": True,    # re-apply the proxy when the network
                                   # swaps it / re-addresses us mid-session
    # SLEEP IS NOT A STOP. A suspend restores the system proxy (a sleeping
    # machine must never point at a dead listener) and this decides what
    # happens on resume: True = start protecting again by itself, which is
    # what a user who never pressed Stop expects. Reported as "false
    # positions for restore to internet while sleep in background that
    # cause them auto turn off without knowing users".
    "auto_resume": True,
    "env_proxy": False,           # (see below)
    "upstream_failover": True,    # when the network's proxy is DEAD (not refusing): try direct so the outage does not kill the whole session
    "strat_memory": {},           # host -> ClientHello strategy that last worked (persisted)
    "log_retention_days": 14,     # session logs older than this are purged; 0 = keep forever
    "win_geometry": "",           # last window size/position, restored on launch (remember=on)
    # OPT-IN DIAGNOSTICS (hookip/diagupload.py). Declared HERE because
    # Config.load() keeps only keys that exist in DEFAULTS - an undeclared
    # flag would be saved and then silently discarded on the next launch,
    # which is the worst possible behavior for a consent decision.
    "diag_consent": False,        # the user said YES to sharing scrubbed WARN/ERROR
    "diag_consent_asked": False,  # the card was shown once; a "no" is final
    "diag_install_id": "",        # random 128-bit id, NOT a machine fingerprint
    # AUTO-SEND: how eagerly a queued report is uploaded.
    #   "now"   - within a few seconds of the error (default): the report
    #             describes a failure the user just hit, so it is most
    #             useful while that is fresh.
    #   "hourly" - batched, for a metered or slow connection where an
    #             upload per error costs data. Nothing is lost: the queue
    #             holds up to 500 rows and retries.
    #   "manual" - only when the user presses "Send now" in Settings.
    "diag_autosend": "now",
    # Diagnostics toasts: tell the user ONCE that reports stopped going
    # out (a refused key, a dropped table). Silence here meant a broken
    # upload looked exactly like a working one.
    "diag_told_blocked": False,
    # Which configuration warnings the user has already been shown. A bad
    # exclusion ("*.local" covering a whole TLD) is re-detected on every
    # Start; warning each time flooded BOTH the log and - with error
    # reporting on - the server with identical rows. Persisted, so the
    # advice is given once per distinct problem for the life of the config.
    "warned_config": [],          # list of "kind:pattern" strings
}


class Config:
    """Thin mutable wrapper around the settings dict."""

    def __init__(self, data=None):
        # _data MUST be the first assignment: __setattr__ reads it to
        # decide instance-attribute vs settings-dict routing
        self._data = dict(DEFAULTS)
        # load/save state surfaced for the app (all plain attributes,
        # never persisted):
        #   quarantined      a bad file was moved aside during load
        #   quarantine_path  where that file went
        #   degraded         this session could not read the encryption
        #                    key (transient registry error) — settings
        #                    were left untouched and saves are refused
        #   last_save_error  message of the last failed save()
        self.quarantined = False
        self.quarantine_path = None
        self.degraded = False
        # A corrupt/unreadable settings file that could NOT be moved to
        # .bad: defaults are shown for this session, but save() must never
        # overwrite the original (the user's site list is still on disk).
        self.save_blocked = False
        # set when the primary file was missing/corrupt and the encrypted
        # secondary copy supplied this session's settings
        self.recovered_from_backup = False
        self.last_save_error = None
        # dict(DEFAULTS) SHARES nested mutables with the class default —
        # an in-place cfg.excluded.append(...) or strat_memory update would
        # corrupt DEFAULTS for every future Config() in this process.
        # Copy them so mutation stays instance-local (all call sites rebind
        # today; this makes the hazard impossible rather than avoided).
        self._data["excluded"] = list(self._data["excluded"])
        self._data["strat_memory"] = dict(self._data["strat_memory"])
        self._data["warned_config"] = list(self._data["warned_config"])
        if data:
            clean = {k: v for k, v in data.items() if k in DEFAULTS}
            self._data.update(self._sanitize(clean))

    @staticmethod
    def _sanitize(clean):
        """Type-check loaded settings: a hand-edited (or corrupt) settings.json
        must not put a string into cfg.port or a string into the excluded
        LIST (which used to explode into single characters in the editor box)."""
        # bool is an int subclass: a JSON `true` used to pass the int check
        # and silently become port 1 / fragment size 1
        for k, lo, hi in (("port", 1, 65535), ("fragment_size", 1, 255),
                          ("log_retention_days", 0, 3650)):
            v = clean.get(k)
            if not isinstance(v, int) or isinstance(v, bool) or not (lo <= v <= hi):
                clean[k] = DEFAULTS[k]
        if clean.get("strategy") not in ("smart", "chunk", "random"):
            clean["strategy"] = DEFAULTS["strategy"]
        if clean.get("proxy_mode") not in ("manual", "pac", "both"):
            clean["proxy_mode"] = DEFAULTS["proxy_mode"]
        for k in ("doh_enabled", "verbose", "remember", "minimize_to_tray",
                  "start_with_windows", "env_proxy", "upstream_failover",
                  "fullscreen_allowed", "auto_resume", "auto_moving_proxy",
                  "diag_consent", "diag_consent_asked", "diag_told_blocked"):
            if not isinstance(clean.get(k), bool):
                clean[k] = DEFAULTS[k]
        if clean.get("diag_autosend") not in ("now", "hourly", "manual"):
            clean["diag_autosend"] = DEFAULTS["diag_autosend"]
        _did = clean.get("diag_install_id")
        if (not isinstance(_did, str) or len(_did) > 64
                or not all(c.isascii() and (c.isalnum() or c in "-_")
                           for c in _did)):
            clean["diag_install_id"] = DEFAULTS["diag_install_id"]
        _wc = clean.get("warned_config")
        if (not isinstance(_wc, list)
                or not all(isinstance(x, str) and x for x in _wc)):
            clean["warned_config"] = list(DEFAULTS["warned_config"])
        else:
            seen_w = set()
            kept_w = []
            for x in _wc:
                t = x.strip()
                if not t or len(t) > 320 or t in seen_w:
                    continue
                seen_w.add(t)
                kept_w.append(t)
            clean["warned_config"] = kept_w[:256]
        if not isinstance(clean.get("excluded"), list) or \
                not all(isinstance(x, str) for x in clean["excluded"]):
            clean["excluded"] = list(DEFAULTS["excluded"])
        else:
            # normalize what the UI parser would produce anyway: trimmed,
            # lowercased (domains are case-insensitive), trailing dots and
            # blanks gone, deduped — a hand-edited settings.json used to
            # inject junk entries the PAC then carried verbatim
            seen = set()
            norm = []
            # Reject entries that cannot be a domain/wildcard/IP: a
            # hand-edited settings.json must not inject quotes, backslashes
            # or ";" into ProxyOverride (semicolon is the list separator!)
            # or into the PAC shExpMatch argument.
            # Also reject the other quote and every C0/DEL control char.
            _bad = set('\\";/ \'')
            for x in clean["excluded"]:
                t = x.strip().lower().rstrip(".").strip()
                if (not t or len(t) > 253 or any(c in _bad for c in t)
                        or any(ord(c) < 0x20 or ord(c) == 0x7f for c in t)
                        or t in seen):
                    continue
                seen.add(t)
                norm.append(t)
            clean["excluded"] = norm
        _tok = clean.get("pac_token")
        if (not isinstance(_tok, str) or len(_tok) > 64
                or not all(c.isascii() and (c.isalnum() or c in "-_")
                           for c in _tok)):
            clean["pac_token"] = DEFAULTS["pac_token"]
        if not isinstance(clean.get("win_geometry"), str):
            clean["win_geometry"] = DEFAULTS["win_geometry"]
        _up = clean.get("upstream_proxy")
        if (not isinstance(_up, str) or len(_up) > 512
                or any(ord(c) < 32 or ord(c) == 127 for c in _up)):
            clean["upstream_proxy"] = DEFAULTS["upstream_proxy"]
        sm = clean.get("strat_memory")
        now = int(time.time())
        if isinstance(sm, dict):
            # per-entry filter: one hand-edited bad value must not throw
            # away the whole learned map (all-or-nothing used to reset it)
            # Two persisted forms are accepted:
            #   legacy  host: "smart"            -> stamped t=now
            #   current host: {"s": "smart", "t": epoch}
            entries = {}
            for k, v in sm.items():
                if (not isinstance(k, str) or not k or len(k) > 253
                        or any(ord(c) < 0x21 or ord(c) == 0x7f for c in k)
                        or any(c in k for c in "\"'\\;")):
                    continue
                if isinstance(v, str) and \
                        v in ("smart", "chunk", "random", "raw"):
                    entries[k] = {"s": v, "t": now}
                elif isinstance(v, dict):
                    s, t = v.get("s"), v.get("t")
                    if isinstance(s, str) and \
                            s in ("smart", "chunk", "random", "raw") and \
                            isinstance(t, int) and not isinstance(t, bool):
                        entries[k] = {"s": s, "t": t}
            clean["strat_memory"] = entries
        else:
            clean["strat_memory"] = {}
        # bound it: a marathon session on a browsing-heavy machine can
        # learn thousands of hosts; keep the NEWEST 256 by timestamp
        if len(clean["strat_memory"]) > 256:
            top = sorted(clean["strat_memory"].items(),
                         key=lambda kv: kv[1].get("t", 0),
                         reverse=True)[:256]
            clean["strat_memory"] = dict(top)
        return clean

    # -- dict-style access ------------------------------------------------
    def __getattr__(self, name):
        try:
            return self.__dict__["_data"][name]
        except KeyError:
            raise AttributeError(name)

    def __setattr__(self, name, value):
        if name == "_data":
            self.__dict__["_data"] = value
        elif name in self._data:
            self._data[name] = value
        else:
            self.__dict__[name] = value

    # -- persistence ------------------------------------------------------
    def _quarantine(self):
        """Move the unreadable settings file aside (never raises).

        The quarantine NEVER overwrites an earlier .bad: the second bad
        file gets a timestamped name (plus a counter when even that name
        is taken). The final path is exposed as cfg.quarantine_path.

        THE NAME IS RESERVED, NOT GUESSED. The loop below used to test
        `os.path.exists` and then `os.replace` - two separate reads of the
        filesystem with a whole scan in between. A one-second wall-clock
        rollover inside that gap (or any file appearing at the chosen name)
        meant the replace DESTROYED the quarantine it was told never to
        overwrite. Now the candidate is created atomically with O_EXCL, so
        the name is ours or we move on to the next one; FileExistsError
        IS the collision test."""
        base = SETTINGS_PATH + ".bad"
        if not os.path.isfile(SETTINGS_PATH):
            # NOTHING TO QUARANTINE. The old code still ran `os.replace`
            # on a path that may not exist, and move-on-missing is a no-op
            # there - but the RESERVED placeholder created below would then
            # be left behind, and a diagnostic run against the real folder
            # once did exactly that. A missing file short-circuits instead.
            self.quarantine_path = None
            return
        stem = base + "." + time.strftime("%Y%m%d-%H%M%S")
        # the plain name first (it is never taken by this session once the
        # first quarantine has happened), then the timestamped stem, then
        # the deterministic counter chain: .1, .2, .3 ...
        #
        # FileExistsError IS the collision test, so a plain name that was
        # already there produces exactly the old outcome (stem, then .1,
        # then .2) - the counter chain is preserved, not replaced.
        names = [base] + [stem if n == 0 else f"{stem}.{n}"
                          for n in range(0, 1000)]
        # THE MODE IS COPIED FROM THE FILE BEING MOVED, never a constant:
        # os.open's third argument becomes the new file's Windows DACL, and
        # a 0o444 literal builds a read-only DACL that the OPEN ITSELF
        # cannot satisfy - measured: "WinError 5 Access is denied" on every
        # candidate, so the move silently never happened. Reading the real
        # file's mode is the answer the process demonstrably holds the right
        # to, and a read-only settings.json quarantines like any other.
        try:
            mode = stat.S_IMODE(os.stat(SETTINGS_PATH).st_mode) | stat.S_IWUSR
            mode &= 0o666
        except OSError:
            mode = 0o600
        target = None
        for cand in names:
            try:
                fd = os.open(cand, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
            except FileExistsError:
                continue
            except OSError:
                break               # cannot reserve any name -> give up
            os.close(fd)
            target = cand
            break
        if target is None:
            self.quarantine_path = None
            self.save_blocked = True
            return
        try:
            os.replace(SETTINGS_PATH, target)
            self.quarantine_path = target
            self.quarantined = True
        except OSError:
            self.quarantine_path = None
            # PERMISSION/LOCK FAILURE: the unreadable file is still at the
            # real settings path. Defaults are safe to show, but the first
            # save would overwrite that original (the exact "all settings
            # went fresh" data-loss report). Block saving for this session.
            self.save_blocked = True
            try:                # never leave the empty placeholder behind
                os.unlink(target)
            except OSError:
                pass

    @staticmethod
    def _backup_path():
        return SETTINGS_PATH + ".bak"

    @classmethod
    def _load_backup(cls):
        """Encrypted secondary copy: last line of defence when a cleanup
        tool deletes or truncates settings.json. Returns a Config or None."""
        try:
            with open(cls._backup_path(), "rb") as fh:
                raw = fh.read()
        except OSError:
            return None
        try:
            text = raw.decode("utf-8")
            if not text.startswith(dataguard.CFG_MAGIC):
                return None
            plain = dataguard.decrypt_bytes(text)
            if plain is None:
                return None
            loaded = json.loads(plain.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None
        if not isinstance(loaded, dict):
            return None
        c = cls(loaded)
        c.recovered_from_backup = True
        return c

    @classmethod
    def load(cls):
        try:
            with open(SETTINGS_PATH, "rb") as fh:
                raw_bytes = fh.read()
        except OSError:
            # PRIMARY GONE: software cleanup/AV quarantine deleted it. The
            # encrypted secondary copy keeps the user from starting fresh.
            b = cls._load_backup()
            if b is not None:
                return b
            try:
                backup_exists = os.path.isfile(cls._backup_path())
            except OSError:
                backup_exists = False
            if backup_exists and not dataguard.using_per_install_key():
                # The backup may be perfectly good; the registry key is
                # temporarily unreadable. Never let defaults overwrite it.
                c = cls()
                c.degraded = True
                return c
            return cls()
        try:
            raw = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raw = ""
        if raw.startswith(dataguard.CFG_MAGIC):
            # encrypted-at-rest settings (the normal case)
            plain = dataguard.decrypt_bytes(raw)
            if plain is None:
                if not dataguard.using_per_install_key():
                    # DEGRADED KEY SESSION: the file was written by a
                    # session whose registry key we cannot read right
                    # now (transient registry error). It is probably
                    # PERFECTLY GOOD — quarantining it here would lose
                    # it; and save() refusing protects it too. Leave the
                    # file exactly where it is.
                    c = cls()
                    c.degraded = True
                    return c
                # ours but UNREADABLE (corrupt blob / copied from another
                # account): quarantine instead of silently falling back
                # to defaults — falling back here would wipe the user's
                # site list on the next save. os.replace moves the bad
                # file aside; save() writes a fresh settings.json and
                # never touches the .bad file.
                c = cls()
                c._quarantine()
                b = cls._load_backup()
                if b is not None:
                    b.save_blocked = c.save_blocked
                    b.quarantined = c.quarantined
                    b.quarantine_path = c.quarantine_path
                    return b
                # the caller surfaces this loudly (log + toast) — the old
                # file with the user's site list is recoverable at .bad
                return c
            try:
                loaded = json.loads(plain.decode("utf-8"))
            except ValueError:
                loaded = None
            if not isinstance(loaded, dict):
                # decryptable but NOT valid settings JSON (truncated
                # write, hand-edit gone wrong): quarantine under the
                # same rules — the next save must not clobber it
                c = cls()
                c._quarantine()
                b = cls._load_backup()
                if b is not None:
                    b.save_blocked = c.save_blocked
                    b.quarantined = c.quarantined
                    b.quarantine_path = c.quarantine_path
                    return b
                return c
            return cls(loaded)
        # legacy plaintext file (older version / manual edit): honor it;
        # the next save() re-encrypts it. Invalid JSON / non-dict is
        # quarantined too — a hand-edited broken file must not be
        # silently overwritten by the next save.
        try:
            loaded = json.loads(raw)
        except ValueError:
            loaded = None
        if not isinstance(loaded, dict):
            c = cls()
            if raw.strip():          # an empty/whitespace file is just a
                c._quarantine()      # never-saved placeholder — no history
            b = cls._load_backup()
            if b is not None:
                b.save_blocked = c.save_blocked
                return b
            return c                 # to preserve, leave it alone
        return cls(loaded)

    def _persist_view(self):
        """The dict that is actually WRITTEN to disk.

        LIVE IS NOT THE SAME AS SAVED. Two fields hold a runtime value
        that must never survive a restart:

          * `port` after a fallback bind (the listener moved to 18890/…
            because the configured port was taken; saving it silently
            replaced the user's choice, and an OS-assigned port can sit
            inside a Windows reserved range so the NEXT launch failed to
            bind what HookIP had saved for itself);
          * `upstream_proxy` when it came from NETWORK DETECTION (a
            corporate/hotel proxy); persisting it chains HookIP through
            a dead LAN proxy on the next launch at home.

        This lives HERE, not in the UI's save helper, because the proxy
        ticker also saves (strategy memory, every 5 minutes and on stop)
        and used to write both runtime values straight to disk - the
        "settings changed by themselves" report.
        """
        data = dict(self._data)
        pf = self.__dict__.get("_port_fallback_from")
        if pf:
            try:
                data["port"] = int(pf)
            except (TypeError, ValueError):
                pass
        if self.__dict__.get("_persist_upstream_set", False):
            data["upstream_proxy"] = str(
                self.__dict__.get("_persist_upstream") or "")
        return data

    def save(self):
        tmp = None
        try:
            # DEGRADED KEY SESSION: refuse to overwrite an encrypted file
            # we cannot decrypt this session (using_per_install_key()
            # False = transient registry error). Overwriting it would
            # destroy settings written by the real key.
            if self.degraded:
                self.last_save_error = (
                    "degraded session: the encryption key could not be "
                    "read, existing settings were left untouched")
                return False
            if getattr(self, "save_blocked", False):
                self.last_save_error = (
                    "refused to overwrite the unreadable settings file; "
                    "it could not be moved aside, so defaults were used "
                    "without replacing the original")
                return False
            try:
                with open(SETTINGS_PATH, "rb") as fh:
                    existing = fh.read(16)
            except OSError:
                existing = b""
            if existing.startswith(dataguard.CFG_MAGIC.encode("ascii")):
                try:
                    with open(SETTINGS_PATH, "rb") as fh:
                        enc = fh.read()
                except OSError:
                    enc = ""
                if dataguard.decrypt_bytes(enc) is None and \
                        not dataguard.using_per_install_key():
                    self.last_save_error = (
                        "refused to overwrite encrypted settings that this "
                        "session cannot decrypt (key unavailable)")
                    return False
            os.makedirs(APP_DIR, exist_ok=True)
            # One encrypted payload for BOTH copies; the secondary copy is
            # the recovery path when a cleanup/security tool later deletes
            # or truncates the primary file.
            payload = dataguard.encrypt_bytes(
                json.dumps(self._persist_view(), indent=2).encode("utf-8"))
            # atomic write: settings.json is replaced only after the temp
            # file is fully on disk — a crash or power loss mid-save can no
            # longer corrupt the settings file (it used to truncate it)
            # UNIQUE temp name per thread: saves can legitimately happen
            # from two threads (PAC-token bootstrap, settings dialog) — a
            # shared .tmp let the second writer truncate the first one's
            # file mid-write and publish a corrupt mix.
            tmp = SETTINGS_PATH + f".{os.getpid()}.{threading.get_ident()}.tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                # DPAPI-encrypted at rest: a copied settings.json shows no
                # bypassed-site list, no port, nothing to profile
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, SETTINGS_PATH)
            # SECONDARY COPY (best effort, atomic). A failure here must not
            # fail the primary save; the watchdog/key recovery still work.
            btmp = None
            try:
                btmp = self._backup_path() + f".{os.getpid()}." \
                    f"{threading.get_ident()}.tmp"
                with open(btmp, "w", encoding="utf-8") as bf:
                    bf.write(payload)
                    bf.flush()
                    os.fsync(bf.fileno())
                os.replace(btmp, self._backup_path())
            except Exception:  # noqa: BLE001 — main save already succeeded
                try:
                    if btmp and os.path.exists(btmp):
                        os.remove(btmp)
                except OSError:
                    pass
            self.last_save_error = None
            return True
        except OSError as exc:
            self.last_save_error = str(exc)
            # tmp may be unbound if makedirs failed before the assignment
            try:
                if tmp and os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            return False
        except Exception as exc:   # noqa: BLE001 — save() must never raise
            self.last_save_error = f"{type(exc).__name__}: {exc}"
            try:
                if tmp and os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            return False

    def snapshot(self):
        return dict(self._data)
