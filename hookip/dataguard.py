r"""Data-theft guard: encrypts everything sensitive HookIP keeps on disk.

Threat: malware running on this machine bulk-copies folders (browsers,
apps, %LOCALAPPDATA%) looking for browsing history, site lists and
saved settings. HookIP's log files ARE a browsing history and
settings.json IS a list of bypassed sites — in plaintext, both are a
bounty for that scan.

Guard, in layers (all stdlib/ctypes, still no admin):
1. LOG ENCRYPTION (DPAPI + per-install key): every session log line is
   encrypted individually (CryptProtectData, user scope + a random
   32-byte per-install key) before it touches disk. A copied .hlog file
   is opaque base64 blobs — no domains, no verdicts, nothing to grep.
2. SETTINGS ENCRYPTION: settings.json is encrypted whole. A plaintext
   file found at load (older version / manual edit) is honored once and
   re-encrypted on the next save.
3. FOLDER ACL HARDENING: the HookIP data directory's inherited ACEs
   are stripped and access is granted to the current user's SID and
   SYSTEM (both as *SID, not account names, so domain-joined and
   Microsoft-account machines resolve unambiguously). Malware running
   as a different (non-admin) account or at low integrity gets nothing.
4. MIGRATION: at startup, any legacy plaintext .log files left by older
   versions are encrypted and merged into .hlog files. The source .log
   is claimed first by renaming it to foo.log.migrating (a locked file
   is skipped without writing anything — nothing is ever appended to a
   .hlog for a source that could not be claimed, so a lock cannot
   duplicate lines), the claim file is deleted last, a leftover
   foo.log.migrating from a crashed run is finished on the next run, and
   each merge writes ONE encrypted idempotency marker
   ("# migrated <name> sha256=<hex>") as the last line of the migrated
   block — a rerun scans the .hlog for that marker and skips the merge
   if the same source file was already migrated, so no duplicates and
   an existing .hlog is never overwritten.
5. ENTROPY UPGRADE: one-time re-encryption of log lines and settings
   that were still written with the legacy static entropy.
6. PLAINTEXT HYGIENE: a startup sweep deletes plaintext leftovers the
   current code never reads (older versions' winhttp dumps, stale temp
   scripts); the crash marker, the system-proxy backup and restore.cmd
   credentials are encrypted/masked at the source; session logs age out
   after a retention window (default 14 days) instead of hoarding a
   years-deep browsing history forever.

Why the per-install key: the original entropy was a constant in the
public source AND inside the exe, so any generic DPAPI decryptor — or
anything that greps embedded strings out of the binary — could decrypt
every HookIP file at rest. The key is now random per install.

v3 storage (theft-resistant split): the key never sits in one place.
It is split into exactly TWO halves (key = A XOR B) stored in DIFFERENT
locations, each DPAPI-wrapped:

  HKCU\Software\HookIP\DataKey       = DPAPI(A + key-check)
  <data folder>\keystore3.bin        = DPAPI(B + key-check)

A bulk copy of the %LOCALAPPDATA%\HookIP folder alone decrypts to
nothing (half B, useless alone), and a registry dump alone yields only
a DPAPI blob that does not combine without the other location. There is
NO full-key copy in either location: a stolen registry alone cannot
reconstruct the key, even with a DPAPI-aware dumper. The key-check is a
one-way verifier (it cannot recover the key) that catches a mismatched
or half-written pair instead of silently deriving a wrong key. Losing
either half therefore loses the key BY DESIGN. The plaintext pre-upgrade
key value is overwritten during migration (blocked), and a legacy
full-key value written by an older build is removed after migration.
Every file ever written stays decryptable — the key BYTES never
changed, only the storage. The legacy static entropy remains a READ
fallback for pre-upgrade blobs, and upgrade_entropy() re-encrypts them
on the first run after the update.

Length-padding layer: blob SIZES leak information even when encrypted
(hostname fingerprinting from stolen logs). Every new blob pads the
plaintext with 1-64 random NUL bytes before encryption; old blobs
decrypt unchanged.

Honest limits (stated in Diagnostics too): a determined attacker
running as YOUR user account with full access can reverse DPAPI and
collect both halves — no user-space app can stop that; antivirus and
Defender stay the wall for live malware. Also note: encrypting and
deleting plaintext does not erase it from free disk space, OneDrive
version history or existing backups — full erasure needs those layers
too.

Return conventions:
- decrypt_line: None = "not our format"; UNREADABLE = "our format but
  the blob could not be decrypted" (callers can count and report those
  separately, e.g. "N unreadable lines" in Diagnostics).
- decrypt_bytes: None for both foreign input and failed decryption
  (single-call whole-file use; Config.load treats any None as
  "fall back to defaults / legacy plaintext").
"""
import base64
import ctypes
import hashlib
import os
import re
import secrets
import subprocess
import threading
import time
import winreg
from ctypes import wintypes

# ---- per-install encryption key (v2) --------------------------------
# The original entropy was the static string below: public in the repo
# source AND embedded in every built exe, so any generic DPAPI-decryption
# tool — or anything that dumps embedded strings from the binary — could
# decrypt every file at rest. The key is now random per install, stored
# OUTSIDE the data folder (so a bulk folder copy alone is useless) and
# OUTSIDE the binary (so string-scanning the exe finds nothing).
_KEY_REGISTRY_PATH = r"Software\HookIP"
_KEY_REGISTRY_VALUE = "DataKey"
_KEY_LEN = 32
_LEGACY_ENTROPY = b"HookIP-dataguard-v1"   # read fallback for pre-upgrade
                                           # blobs; never used for new writes

# ---- v3 key storage: SPLIT-KEY (theft-resistant layer) ---------------
# v2 stored the RAW 32-byte key at HKCU\Software\HookIP\DataKey. An
# infostealer that dumps HKCU AND grabs the data folder could decrypt
# everything with ZERO HookIP-specific work. v3 keeps the key BYTES the
# same (every file ever written stays decryptable — no re-encryption)
# but changes the STORAGE into exactly TWO separated, individually
# useless halves:
#
#   HKCU\...\DataKey       = b"HKKEY3:" + b64(DPAPI(A || check, entA))
#   <data folder>\keystore3.bin = b"HKKEY3:" + b64(DPAPI(B || check, entB))
#
#   key = A XOR B
#
# - folder-theft alone (the classic infostealer grab): no key.
# - registry dump alone: one wrapped half + a one-way key-check; the
#   full key is NOT stored there (an older build's DataKeyFull value is
#   removed on load). Reconstructing the key needs BOTH locations.
# - both halves: the shared check verifies they describe the same key
#   (a partial write is rejected instead of deriving a garbage key).
# The plaintext v2 value is DELETED after a successful migration
# (blocked). Losing either half loses the key by design: that is what
# "split between two DPAPI-wrapped halves" means.
_KEY3_MAGIC = b"HKKEY3:"
_KEY_FULL_VALUE = "DataKeyFull"   # legacy only: removed on load, never written
_KEYSTORE_NAME = "keystore3.bin"
_WRAP_ENT_A = b"HookIP-keywrap-v3-half-A"
_WRAP_ENT_B = b"HookIP-keywrap-v3-half-B"
_WRAP_ENT_FULL = b"HookIP-keywrap-v3-full"   # legacy only
_KEY_CHECK_LEN = 16
_KEYSTORE_PATH = None       # set at first use (needs config.APP_DIR)


def _key_check(key: bytes) -> bytes:
    """One-way 16-byte verifier for a recombined key.

    It is derived from the full key, so it can check that the two wrapped
    halves belong together WITHOUT giving a registry-only thief enough
    information to recover the missing half (the key is 32 random bytes).
    """
    return hashlib.sha256(b"HookIP-key-check-v3:" + key).digest()[
        :_KEY_CHECK_LEN]


def _keystore_path():
    """keystore3.bin next to the encrypted data (config.APP_DIR — lazy
    import, config imports THIS module at module level)."""
    global _KEYSTORE_PATH
    if _KEYSTORE_PATH is None:
        from .config import APP_DIR
        _KEYSTORE_PATH = os.path.join(APP_DIR, _KEYSTORE_NAME)
    return _KEYSTORE_PATH


def _dpapi_wrap(data, ent_bytes):
    """CryptProtectData with CUSTOM entropy (independent of the
    per-install key — this WRAPS key material, it does not encrypt user
    data). Returns the blob bytes; None when DPAPI refused."""
    ent, keep_ent = _blob(ent_bytes)
    pin, keep_in = _blob(data)
    pout = _DATA_BLOB()
    ok = _crypt32.CryptProtectData(ctypes.byref(pin), None,
                                   ctypes.byref(ent),
                                   None, None,
                                   _CRYPTPROTECT_UI_FORBIDDEN,
                                   ctypes.byref(pout))
    if not ok:
        return None
    try:
        return ctypes.string_at(pout.pbData, pout.cbData)
    finally:
        _kernel32.LocalFree(ctypes.cast(pout.pbData, ctypes.c_void_p))


def _dpapi_unwrap(blob, ent_bytes):
    """Inverse of _dpapi_wrap; None on failure."""
    ent, keep_ent = _blob(ent_bytes)
    out = _unprotect_once(blob, ent)
    return out


def _wrap3(payload):
    return _KEY3_MAGIC + base64.b64encode(payload)


def _unwrap3(raw):
    """b'HKKEY3:<b64>' -> plaintext bytes; None for anything else."""
    if not (isinstance(raw, bytes) and raw.startswith(_KEY3_MAGIC)):
        return None
    try:
        return base64.b64decode(raw[len(_KEY3_MAGIC):], validate=True)
    except (ValueError, TypeError):
        return None


def _reg_get(value_name, reg_path=None):
    """Raw registry value (None when missing; raises OSError when the
    KEY itself is unreachable — the caller distinguishes)."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            reg_path or _KEY_REGISTRY_PATH) as k:
            raw, _typ = winreg.QueryValueEx(k, value_name)
        return raw
    except FileNotFoundError:
        return None


def _load_key_v3_detail():
    """Recombine the split key and report what the storage looked like.

    Returns (key, state):
      "ok"      a valid pair was loaded and key is the 32-byte key;
      "missing" neither v3 half exists (safe first-run creation);
      "legacy"  a raw v2 32-byte key with no v3 keystore (safe migration);
      "broken"  one half exists without the other, or the pair is
                malformed, undecryptable or mismatched.

    Registry errors PROPAGATE: an unreachable registry is never a reason
    to touch the stored key. "broken" is deliberately distinct from
    "missing": overwriting a half-present or corrupt pair would destroy
    the surviving half, so the caller must degrade instead of rotating.
    Never writes."""
    raw_a = _reg_get(_KEY_REGISTRY_VALUE)
    raw_b = None
    try:
        with open(_keystore_path(), "rb") as f:
            raw_b = f.read()
    except OSError:
        pass
    a_ok = isinstance(raw_a, bytes) and raw_a.startswith(_KEY3_MAGIC)
    b_ok = isinstance(raw_b, bytes) and raw_b.startswith(_KEY3_MAGIC)
    if a_ok and b_ok:
        pa = _dpapi_unwrap(_unwrap3(raw_a), _WRAP_ENT_A)
        pb = _dpapi_unwrap(_unwrap3(raw_b), _WRAP_ENT_B)
        if pa and pb:
            if len(pa) == _KEY_LEN and len(pb) == _KEY_LEN:
                return bytes(x ^ y for x, y in zip(pa, pb)), "ok"
            if (len(pa) == _KEY_LEN + _KEY_CHECK_LEN
                    and len(pb) == _KEY_LEN + _KEY_CHECK_LEN):
                a = pa[:_KEY_LEN]
                b = pb[:_KEY_LEN]
                key = bytes(x ^ y for x, y in zip(a, b))
                if pa[_KEY_LEN:] == pb[_KEY_LEN:] == _key_check(key):
                    return key, "ok"
        return None, "broken"
    if a_ok or b_ok:
        return None, "broken"
    if raw_a is None and raw_b is None:
        return None, "missing"
    if (isinstance(raw_a, bytes) and len(raw_a) == _KEY_LEN
            and raw_b is None):
        return None, "legacy"
    return None, "broken"


def _load_key_v3():
    """Recombine the split key. Returns the 32-byte key, or None when v3
    storage is not present/usable (the caller falls back and may
    migrate). Registry errors PROPAGATE: the caller must treat an
    unreachable registry as 'unreachable' (degrade, never re-create) —
    only a PROVEN absence may trigger a fresh key. Never writes.

    Accepts the older 32-byte half payloads (pre-check builds) and the
    current 32-byte half + 16-byte key-check payloads; a checked pair
    whose verifier mismatches is rejected, never turned into a wrong
    key."""
    return _load_key_v3_detail()[0]


def _load_key_full_fallback():
    """LEGACY MIGRATION ONLY: the DPAPI-wrapped FULL key an older build
    wrote to the registry. It is never written by this version; when it
    is the only way to recover pre-existing data it is consumed once and
    then deleted from the registry so no whole-key copy survives.
    Returns the key or None. Registry errors PROPAGATE (see
    _load_key_v3). Never writes."""
    raw = _reg_get(_KEY_FULL_VALUE)
    if not (isinstance(raw, bytes) and raw.startswith(_KEY3_MAGIC)):
        return None
    key = _dpapi_unwrap(_unwrap3(raw), _WRAP_ENT_FULL)
    if key and len(key) == _KEY_LEN:
        return key
    return None


def _delete_full_fallback():
    """Remove a legacy full-key recovery value (best effort). The key
    promise is two DPAPI-wrapped halves; no full-key copy may remain."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            _KEY_REGISTRY_PATH, 0,
                            winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, _KEY_FULL_VALUE)
    except OSError:
        pass


def _restore_key_storage(old_a, old_b):
    """Best-effort rollback of the two key locations after a partial
    _write_key_v3. Never raises: a failed rollback still leaves the
    loader refusing to rotate a broken pair (see _load_key)."""
    path = _keystore_path()
    tmp = None
    try:
        if old_b is None:
            try:
                os.remove(path)
            except FileNotFoundError:
                pass
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            tmp = path + f".{os.getpid()}.{threading.get_ident()}.rollback.tmp"
            with open(tmp, "wb") as f:
                f.write(old_b)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
            tmp = None
    except OSError:
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass
    try:
        if old_a is None:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                _KEY_REGISTRY_PATH, 0,
                                winreg.KEY_SET_VALUE) as k:
                try:
                    winreg.DeleteValue(k, _KEY_REGISTRY_VALUE)
                except FileNotFoundError:
                    pass
        else:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER,
                                  _KEY_REGISTRY_PATH) as k:
                winreg.SetValueEx(k, _KEY_REGISTRY_VALUE, 0,
                                  winreg.REG_BINARY, old_a)
    except OSError:
        pass


def _write_key_v3(key: bytes) -> bool:
    """Write the two split halves for `key` (migration or fresh creation).
    Returns True when BOTH halves are in place; False when any write
    failed (caller keeps the old storage). A failed second write rolls
    the first location back so a mismatched pair is not left behind.
    A legacy full-key value is deleted only after both halves succeed:
    it is the last recovery copy when a write fails."""
    # Explicit, not an assert: `python -O` strips asserts and a non-bytes
    # key would reach the XOR/DPAPI path below.
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("key must be bytes")
    key = bytes(key)
    check = _key_check(key)
    a = secrets.token_bytes(_KEY_LEN)
    b = bytes(x ^ y for x, y in zip(a, key))
    wa = _dpapi_wrap(a + check, _WRAP_ENT_A)
    wb = _dpapi_wrap(b + check, _WRAP_ENT_B)
    if not (wa and wb):
        return False
    try:
        old_a = _reg_get(_KEY_REGISTRY_VALUE)
    except OSError:
        return False
    old_b = None
    try:
        with open(_keystore_path(), "rb") as f:
            old_b = f.read()
    except OSError:
        old_b = None
    tmp = None
    try:
        os.makedirs(os.path.dirname(_keystore_path()), exist_ok=True)
        tmp = _keystore_path() + f".{os.getpid()}.{threading.get_ident()}.tmp"
        with open(tmp, "wb") as f:
            f.write(_wrap3(wb))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, _keystore_path())
        tmp = None
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER,
                              _KEY_REGISTRY_PATH) as k:
            winreg.SetValueEx(k, _KEY_REGISTRY_VALUE, 0,
                              winreg.REG_BINARY, _wrap3(wa))
    except OSError:
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass
        _restore_key_storage(old_a, old_b)
        return False
    _delete_full_fallback()
    return True

# (the whole-key bytes are no longer kept in a module global at all —
# they exist transiently inside _key_material/_make_key_entropy only)
_legacy_fallback = False   # registry unusable -> degraded to static entropy
_key_lock = threading.Lock()
# ---- anti-debug hardening: split halves, honest limits ---------------
# x64dbg/x32dbg-class tools attach to a PID and scan memory: a
# long-lived buffer holding the whole 32-byte key (the pre-v4 design)
# handed the key to any memory dump. The steady-state in-memory store is
# two XOR halves in SEPARATE buffers; each DPAPI call builds a throwaway
# entropy buffer directly from the halves (no Python whole-key bytes in
# _make_key_entropy) and ZEROES that buffer after the call. Honest limits:
# key creation/migration and the diagnostic helper _key_material() do
# materialize full key bytes transiently, CPython/DPAPI may keep copies,
# and any debugger attached to this process can read the buffers or watch
# the DPAPI call itself. This raises the cost of a generic memory scan; it
# is not a defense against a live debugger (antivirus/EPP is the wall).
_KEY_H1 = None             # first half: secrets.token_bytes at init
_KEY_H2 = None             # second half: H1 XOR key
_KEY_LOADED = False        # replaces the _ENTROPY_BLOB-is-not-None sentinel


def _read_key_value():
    """Raw registry value behind the per-install key (raises OSError)."""
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _KEY_REGISTRY_PATH) as k:
        raw, _typ = winreg.QueryValueEx(k, _KEY_REGISTRY_VALUE)
    return raw


def _probe_key():
    """Registry probe. Returns (status, key):
    'ok' (legacy v2 key loaded), 'missing' (value absent — safe to
    create on a proven first run), 'invalid' (present but wrong
    type/len — treated as broken storage, never overwritten),
    'unreachable' (transient registry failure — we do NOT know whether
    the value exists). Only 'missing' with no v3 storage may be
    answered with a NEW key."""
    for attempt in (0, 1):
        try:
            raw = _read_key_value()
            if isinstance(raw, bytes) and len(raw) == _KEY_LEN:
                return ("ok", raw)
            return ("invalid", None)
        except FileNotFoundError:
            return ("missing", None)
        except OSError:
            # TRANSIENT registry failure (AV lock, key momentarily busy):
            # the old code regenerated the key on ANY OSError and
            # OVERWROTE a perfectly good one, orphaning every file ever
            # written with it. Retry once; only create a key when the
            # absence/invalidity is PROVEN.
            if attempt == 0:
                time.sleep(0.05)
                continue
            return ("unreachable", None)
    return ("unreachable", None)   # pragma: no cover — loop returns above


def _create_key():
    """Create a fresh per-install key AND persist it as v3 split
    storage; None when the registry refuses. After writing, the split
    storage is re-loaded and THAT key is used: an unguarded writer (an
    older process) may have overwritten ours in between."""
    key = secrets.token_bytes(_KEY_LEN)
    if not _write_key_v3(key):
        return None
    try:
        reloaded = _load_key_v3()
    except OSError:
        reloaded = None
    return reloaded if reloaded is not None else key


# first-run cross-process race: two HookIP processes probing the (still
# missing) key at the same instant would each create one and the loser's
# files would be orphaned. A named mutex serializes the probe-and-create.
_KEY_INIT_MUTEX = r"Local\HookIP_KeyInit"
_WAIT_OBJECT_0 = 0x00000000
_WAIT_ABANDONED = 0x00000080


def _load_key():
    """Load (or create) the per-install key. Called on every crypto call
    but does real work once per process; thread-safe."""
    global _legacy_fallback, _KEY_H1, _KEY_H2, _KEY_LOADED
    if _KEY_LOADED:                    # lock-free fast path
        return
    with _key_lock:
        if _KEY_LOADED:
            return
        # cross-process init mutex: if it cannot be created or the wait
        # times out we continue without it exactly as before (best-effort)
        held = None
        try:
            m = _kernel32.CreateMutexW(None, False, _KEY_INIT_MUTEX)
            if m:
                if _kernel32.WaitForSingleObject(m, 5000) in (
                        _WAIT_OBJECT_0, _WAIT_ABANDONED):
                    held = m      # WAIT_ABANDONED: previous owner died;
                                  # the mutex IS ours, safe to proceed
                else:
                    _kernel32.CloseHandle(m)   # 5 s timeout: unguarded
        except Exception:  # noqa: BLE001 — mutex trouble must not break crypto
            held = None
        try:
          try:
            # v3 split storage first (A from the registry, B from the
            # data folder; both DPAPI-wrapped, individually useless)
            try:
                key, v3_state = _load_key_v3_detail()
                v3_err = None
            except OSError as exc:
                key, v3_state, v3_err = None, "unreachable", exc
            if key is not None:
                # A legacy build may have left a full-key value in the
                # registry; the promise is two DPAPI-wrapped halves only,
                # so remove it as soon as the real halves loaded.
                _delete_full_fallback()
            elif v3_err is None:
                # LEGACY MIGRATION: an older build's full-key value can
                # recover data whose keystore3.bin was lost; re-split it
                # into the two halves and delete the full-key copy only
                # if that write succeeds (the copy is the recovery path).
                try:
                    key = _load_key_full_fallback()
                except OSError:
                    key = None
                if key is not None:
                    _write_key_v3(key)
                else:
                    # legacy v2 PLAINTEXT key (pre-upgrade installs):
                    # use it, migrate to v3 (overwriting the plaintext
                    # value IS the blocking step) — a failed write rolls
                    # back and retries on the next run
                    status, k2 = _probe_key()
                    if k2 is not None:
                        key = k2
                        _write_key_v3(key)
                    elif v3_state == "missing" and status == "missing":
                        # PROVEN first run (no v3 storage and no legacy
                        # value): create a fresh per-install key under
                        # the mutex when we hold it
                        key = _create_key()
                    # A half-present, mismatched, corrupt or unreadable
                    # storage is NEVER rotated here: the surviving half
                    # may still be restorable from backup, and creating
                    # a new key would overwrite it and destroy that
                    # recovery path. This session degrades to the legacy
                    # entropy; the stored files stay untouched.
            # v3_err set: registry unreachable — do NOT write anything;
            # the stored key (if any) stays untouched, old files remain
            # readable on the next run; this session degrades
          finally:
            # ONE release point: the key path used to raise on an unexpected
            # error (e.g. the key-material ACL step) with the mutex still
            # held and never closed - every later process then waited the
            # full 5 s and continued unguarded. This runs even when the
            # inner block raised, and the `except` right after turns the
            # error into the legacy-entropy fallback explicitly.
            if held is not None:
                try:
                    _kernel32.ReleaseMutex(held)
                except Exception:
                    pass
                try:
                    _kernel32.CloseHandle(held)
                except Exception:
                    pass
        except Exception:      # noqa: BLE001 — an unexpected error in the
            # key path (not OSError) used to escape with the mutex held;
            # degrade to the legacy entropy (key stays None) as before
            key = None
        if not isinstance(key, (bytes, bytearray)):
            # no usable registry access (None) - or any non-bytes answer
            # from a broken key path: degrade to the legacy static entropy
            # (old behavior) rather than failing every write or feeding the
            # split below a value it cannot XOR. An assert here vanished
            # under `python -O`.
            key = _LEGACY_ENTROPY
            _legacy_fallback = True
        # split-key-in-memory: steady state keeps only the two XOR halves;
        # `key` is a transient local during init/migration and is deleted
        # after the split (CPython may retain unreferenced copies).
        n = len(key)
        h1 = secrets.token_bytes(n)
        h2 = bytes(x ^ y for x, y in zip(h1, key))
        del key
        _KEY_H1, _KEY_H2 = h1, h2
        _KEY_LOADED = True
        # lock the key-material registry key to the current user + SYSTEM
        # (same cross-account closure as the data-folder ACL; best-effort,
        # once per process, never on patched test paths)
        try:
            _harden_key_acl_once()
        except Exception:      # noqa: BLE001 — never break crypto init
            pass


def _key_material():
    """The whole key, derived on demand from the two in-memory halves.
    Returns None when the key is not loaded."""
    # BOTH halves must be loaded — _KEY_H2 alone is enough for a real
    # recombination only when _KEY_H1 is also present
    if _KEY_H1 is None or _KEY_H2 is None:
        return None
    return bytes(x ^ y for x, y in zip(_KEY_H1, _KEY_H2))


def _make_key_entropy():
    """Fresh (DATA_BLOB, buffer, length) built directly from the two halves.

    The buffer is a THROWAWAY: pass it to one DPAPI call, then hand it to
    _drop_key_entropy. Building it byte-by-byte XOR avoids creating a
    Python bytes object holding the whole key in the steady crypto path.
    Honest limit: a single contiguous buffer must exist for the duration
    of the DPAPI call (Windows requires one; it is zeroed afterwards), and
    key init/migration still uses transient whole-key bytes."""
    if _KEY_H1 is None or _KEY_H2 is None:
        raise OSError("dataguard: per-install key unavailable")
    n = min(len(_KEY_H1), len(_KEY_H2))
    if n <= 0:
        raise OSError("dataguard: per-install key unavailable")
    buf = ctypes.create_string_buffer(n)
    _p = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
    for _i in range(n):
        _p[_i] = int(_KEY_H1[_i]) ^ int(_KEY_H2[_i])
    blob = _DATA_BLOB(n, ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    return blob, buf, n


def _drop_key_entropy(buf, n):
    """Zero the throwaway key buffer (best effort — CPython may have
    transient copies of the plaintext or key, but this buffer is wiped)."""
    try:
        ctypes.memset(buf, 0, n)
    except Exception:          # noqa: BLE001 — never break the crypto call
        pass


def portable_startup_check():
    """Return an honest warning for a portable/no-install data root.

    A portable folder is encrypted with the CURRENT Windows account + the
    registry half of the per-install key. Copying the USB stick to another
    PC/account makes those files unreadable by design (DPAPI is per-user).
    A marker in a read-only folder falls back to LOCALAPPDATA. Returns ""
    when no warning is needed; never raises."""
    try:
        from .config import PORTABLE, PORTABLE_FALLBACK
        if PORTABLE_FALLBACK:
            return ("Data guard: " + PORTABLE_FALLBACK + ". Portable data "
                    "does not follow and encryption stays per Windows user.")
        if not PORTABLE:
            return ""
        return ("Portable mode is active: settings/logs/keystore live beside "
                "the exe. The encryption key is bound to THIS Windows "
                "account (HKCU + DPAPI); copying the folder to another "
                "PC or user will make the encrypted files unreadable, and "
                "no-install mode still writes per-user proxy settings.")
    except Exception:      # noqa: BLE001 - startup advice only
        return ""


def using_per_install_key():
    """True when blobs are/will be written with the random per-install
    key; False when this session degraded to the legacy static entropy
    (registry unreachable). Public: Diagnostics' 'Data protection' row
    and Config.save's degraded-mode guard read it."""
    _load_key()
    return not _legacy_fallback

# sentinel: the line IS ours (HKLOG1:) but the blob failed to decrypt
# (truncated, corrupted, or re-encrypted under a different account).
# Falsy by design: `if text:` cannot misread it as real content.
# Always compare with `is UNREADABLE`.
class _Unreadable:
    def __bool__(self):
        return False

    def __repr__(self):
        return "<UNREADABLE>"


UNREADABLE = _Unreadable()


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_char))]

# legacy-entropy DATA_BLOB built once at import (static bytes)
_LEGACY_BUF = ctypes.create_string_buffer(_LEGACY_ENTROPY, len(_LEGACY_ENTROPY))
_LEGACY_BLOB = _DATA_BLOB(
    len(_LEGACY_ENTROPY), ctypes.cast(_LEGACY_BUF, ctypes.POINTER(ctypes.c_char)))


# ---- ctypes declarations: no pointer truncation, no GC accidents ----
# Private WinDLL instances: ctypes.windll.* returns process-wide cached
# objects, and setting argtypes on them would change behavior for other
# code in this process. use_last_error=True keeps GetLastError accurate.
_crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_advapi32 = ctypes.WinDLL("advapi32")

_BLOB_PTR = ctypes.POINTER(_DATA_BLOB)
_crypt32.CryptProtectData.argtypes = [
    _BLOB_PTR,                # pDataIn
    wintypes.LPCWSTR,         # szDataDescr
    _BLOB_PTR,                # pOptionalEntropy
    wintypes.LPVOID,          # pvReserved
    wintypes.LPVOID,          # pPromptStruct
    wintypes.DWORD,           # dwFlags
    _BLOB_PTR,                # pDataOut
]
_crypt32.CryptProtectData.restype = wintypes.BOOL
_crypt32.CryptUnprotectData.argtypes = [
    _BLOB_PTR,
    ctypes.POINTER(wintypes.LPWSTR),   # ppszDataDescr (we pass None)
    _BLOB_PTR,
    wintypes.LPVOID,
    wintypes.LPVOID,
    wintypes.DWORD,
    _BLOB_PTR,
]
_crypt32.CryptUnprotectData.restype = wintypes.BOOL
# _unprotect_once keeps the failed call's Windows error code here
_last_unprotect_error = 0
_kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
_kernel32.LocalFree.restype = wintypes.HLOCAL

_advapi32.OpenProcessToken.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
_advapi32.OpenProcessToken.restype = wintypes.BOOL
_advapi32.GetTokenInformation.argtypes = [
    wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD)]
_advapi32.GetTokenInformation.restype = wintypes.BOOL
_advapi32.ConvertSidToStringSidW.argtypes = [
    wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)]
_advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL
_kernel32.GetCurrentProcess.restype = wintypes.HANDLE
_kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL,
                                   wintypes.LPCWSTR]
_kernel32.CreateMutexW.restype = wintypes.HANDLE
_kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
_kernel32.WaitForSingleObject.restype = wintypes.DWORD
_kernel32.ReleaseMutex.argtypes = [wintypes.HANDLE]
_kernel32.ReleaseMutex.restype = wintypes.BOOL

# CRYPTPROTECT_UI_FORBIDDEN: never surface a DPAPI prompt from a
# background thread
_CRYPTPROTECT_UI_FORBIDDEN = 0x1

# file magic prefixes: identify guarded formats at a glance
LOG_MAGIC = "HKLOG1:"
CFG_MAGIC = "HKCFG1:"

# HOW MUCH LEGACY PLAINTEXT ONE migrate_plaintext_logs() CALL MAY ENCRYPT.
# Priced, not guessed: one line = one DPAPI call = 1.272 ms measured, so
# 512 KB of source is ~0.5-0.7 s of main-thread time at launch (the app
# pulses the splash across it) and the backlog drains over a few launches.
# The old value was "everything, every launch" - 13.3 s for one 5 MB file.
MIGRATE_BUDGET_BYTES = 512 * 1024


def _blob(data):
    """Return (DATA_BLOB, backing_buffer) — keep the buffer referenced
    until the C call has returned."""
    data = bytes(data)
    buf = ctypes.create_string_buffer(data, len(data))
    blob = _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    return blob, buf


def _unprotect_once(blob, ent_blob):
    """One CryptUnprotectData attempt with the given entropy blob.
    Returns bytes or None (never raises for a failed decrypt). The last
    Windows error code of the failed call is kept in
    _last_unprotect_error for the diagnostics message."""
    pin, keep_in = _blob(blob)
    pout = _DATA_BLOB()
    ok = _crypt32.CryptUnprotectData(ctypes.byref(pin), None,
                                     ctypes.byref(ent_blob),
                                     None, None,
                                     _CRYPTPROTECT_UI_FORBIDDEN,
                                     ctypes.byref(pout))
    if not ok:
        global _last_unprotect_error
        # use_last_error=True keeps this accurate inside the failed call
        _last_unprotect_error = ctypes.get_last_error()
        return None
    try:
        return ctypes.string_at(pout.pbData, pout.cbData)
    finally:
        _kernel32.LocalFree(ctypes.cast(pout.pbData, ctypes.c_void_p))


def _crypt(data, decrypt):
    _load_key()
    # fresh throwaway key buffer per call, zeroed afterwards — a debugger
    # or memory-dump tool never finds a long-lived buffer holding the key
    ent, entbuf, entn = _make_key_entropy()
    try:
        if decrypt:
            # current key first (one call in the common case); pre-upgrade
            # blobs fall back to the legacy static entropy
            out = _unprotect_once(data, ent)
            if out is None and not _legacy_fallback:
                out = _unprotect_once(data, _LEGACY_BLOB)
            if out is None:
                raise OSError("DPAPI CryptUnprotectData failed (last error "
                              f"{_last_unprotect_error}): blob not "
                              "decryptable with the per-install or legacy key")
            return out
        pin, keep_in = _blob(data)
        pout = _DATA_BLOB()
        ok = _crypt32.CryptProtectData(ctypes.byref(pin), None,
                                       ctypes.byref(ent),
                                       None, None,
                                       _CRYPTPROTECT_UI_FORBIDDEN,
                                       ctypes.byref(pout))
        if not ok:
            # use_last_error=True on _crypt32 makes get_last_error() valid
            # here; the real error code lands in Diagnostics
            raise OSError("DPAPI CryptProtectData"
                          f" failed: {ctypes.WinError(ctypes.get_last_error())}")
        try:
            out = ctypes.string_at(pout.pbData, pout.cbData)
        finally:
            _kernel32.LocalFree(ctypes.cast(pout.pbData, ctypes.c_void_p))
        # keep_in/its buffer stay alive until here
        del keep_in
        return out
    finally:
        _drop_key_entropy(entbuf, entn)


# ---- length-padding layer (metadata resistance) ----------------------
# Even encrypted, the SIZE of every at-rest record leaks information: a
# stolen .hlog's blob lengths fingerprint hostnames ("api.openai.com
# longer than x.com") without any decryption. Every new blob now pads
# the plaintext with 1-64 random NUL bytes BEFORE DPAPI, breaking the
# size correlation both per-record and across sessions. Decryption
# strips trailing NULs — safe because log lines (utf-8 'replace') and
# JSON payloads never legitimately end with a NUL byte, and encrypt_bytes
# REJECTS payloads that do. Old unpadded blobs decrypt unchanged.
_PAD_MAX = 64


def _pad_plain(data):
    return data + b"\x00" * (secrets.randbelow(_PAD_MAX) + 1)


def _unpad_plain(data):
    return data.rstrip(b"\x00")


def encrypt_line(text, magic=LOG_MAGIC):
    """One log line -> 'HKLOG1:<base64 dpapi blob>'.

    None is treated as an empty string so a logging path can never
    crash on a bad message; raises TypeError for non-str, non-None.
    Encodes with errors='replace': log lines carry raw host strings that
    Python may decode with surrogateescape — a lone surrogate crashes a
    strict utf-8 encode, and that exception used to escape _emit into
    the proxy's handler. Unpaired surrogates are replaced by '?' —
    lossy, but never an exception.
    """
    if text is None:
        text = ""
    if not isinstance(text, str):
        raise TypeError(f"encrypt_line expects str, got {type(text).__name__}")
    blob = _crypt(_pad_plain(text.encode("utf-8", "replace")),
                  decrypt=False)
    return magic + base64.b64encode(blob).decode("ascii")


def decrypt_line(line):
    """Inverse of encrypt_line.

    Returns:
      str         — decrypted text
      None        — the line is not our format (plain text, blank, ...)
      UNREADABLE  — our format (HKLOG1:) but decryption failed
                    (truncated/corrupt blob, or copied from another
                    Windows account)
    """
    if not isinstance(line, str):
        return None
    line = line.strip()
    if not line.startswith(LOG_MAGIC):
        return None
    try:
        blob = base64.b64decode(line[len(LOG_MAGIC):], validate=True)
        return _unpad_plain(
            _crypt(blob, decrypt=True)).decode("utf-8", "replace")
    except Exception:
        return UNREADABLE


def encrypt_bytes(data):
    """Whole-file payload -> 'HKCFG1:<base64 dpapi blob>' as str.

    bytes or bytearray as-is; str is accepted too (encoded utf-8);
    anything else raises TypeError."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        # bytes(int) silently builds a zero-filled buffer — reject it
        raise TypeError(f"encrypt_bytes expects bytes or str, got {type(data).__name__}")
    data = bytes(data)
    if data.endswith(b"\x00"):
        # the decrypt side strips trailing NULs (length padding) — a
        # payload that legitimately ends with NUL would be silently
        # corrupted, so refuse it instead
        raise ValueError("encrypt_bytes: payload must not end with a NUL "
                         "byte (would collide with length padding)")
    blob = _crypt(_pad_plain(data), decrypt=False)
    return CFG_MAGIC + base64.b64encode(blob).decode("ascii")


def decrypt_bytes(text):
    """Inverse of encrypt_bytes.

    Returns None for foreign/plaintext input AND for decryption
    failure (the whole-file caller wants a single 'cannot use this
    file' signal); never raises for those cases.
    """
    if not isinstance(text, (str, bytes)):
        return None
    text = text.decode("utf-8", "replace") if isinstance(text, bytes) else text
    text = text.strip()
    if not text.startswith(CFG_MAGIC):
        return None
    try:
        blob = base64.b64decode(text[len(CFG_MAGIC):], validate=True)
        return _unpad_plain(_crypt(blob, decrypt=True))
    except Exception:
        return None


def is_encrypted_file(path, magic):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(16).startswith(magic)
    except OSError:
        return False


# ------------------------------------------------------------- SIDs
def _current_user_sid():
    """Current process token's user SID as 'S-1-5-...' (string), or None.

    Uses OpenProcessToken + GetTokenInformation(TokenUser) +
    ConvertSidToStringSidW — the real SID, unambiguous on domain-joined
    and Microsoft-account machines (unlike os.environ['USERNAME']).
    """
    global _cached_sid
    if _cached_sid:
        return _cached_sid
    try:
        advapi32 = _advapi32
        TOKEN_QUERY = 0x0008
        TOKEN_USER = 1  # TOKEN_INFORMATION_CLASS
        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(
                _kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
            return None
        try:
            needed = wintypes.DWORD()
            # probe the required buffer size
            advapi32.GetTokenInformation(token, TOKEN_USER, None, 0,
                                         ctypes.byref(needed))
            if needed.value == 0:
                return None
            buf = ctypes.create_string_buffer(needed.value)
            if not advapi32.GetTokenInformation(
                    token, TOKEN_USER, buf, needed.value, ctypes.byref(needed)):
                return None
            # TOKEN_USER = { SID_AND_ATTRIBUTES { PSID Sid; DWORD Attrs; } }
            psid = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
            if not psid:
                return None
            sid_str = wintypes.LPWSTR()
            if not advapi32.ConvertSidToStringSidW(
                    ctypes.c_void_p(psid), ctypes.byref(sid_str)):
                return None
            try:
                _cached_sid = sid_str.value
            finally:
                _kernel32.LocalFree(ctypes.cast(sid_str, ctypes.c_void_p))
            return _cached_sid
        finally:
            _kernel32.CloseHandle(token)
    except Exception:
        return None


_cached_sid = None


# -------------------------------------------------------------- ACLs
def _icacls_path(path):
    """The icacls spelling of `path`: a stale user-profile segment (the
    folder was created by another Windows account, or the profile was
    renamed) is rewritten to the real name via `icacls /L:`. Falls back to
    the input untouched — best effort, never raises."""
    if os.name != "nt":
        return path
    try:
        old = os.environ.get("USERNAME") or ""
        if not old or os.path.exists(path):
            return path
        from .config import PORTABLE      # lazy: config imports THIS module
        if PORTABLE or old not in path:
            return path
        r = subprocess.run(["icacls", "/L:" + old, "/subst"],
                           capture_output=True, text=True, errors="replace",
                           timeout=10, creationflags=0x08000000)
        if r.returncode != 0:
            return path
        for ln in (r.stdout or "").splitlines():
            # output: "NEW_NAME -> OLD_NAME" (the console code page can
            # mangle names, so only a mapping whose old half matches is used)
            if "->" not in ln:
                continue
            new, _sep, was = ln.rpartition("->")
            if was.strip().casefold() == old.casefold() and new.strip():
                return path.replace(old, new.strip(), 1)
    except Exception:      # noqa: BLE001 — a stale path only loses the ACL fix
        pass
    return path


def harden_dir(path):
    """Strip inherited ACEs; grant full control to the current user's
    SID and to SYSTEM (both via *S-1-5-... so account-name ambiguity on
    domain-joined / Microsoft-account machines cannot mis-grant).

    Success is returncode == 0 from icacls — locale-independent, no
    dependence on English output text. No admin is needed (the dir is
    owned by the current user). OneDrive/AV locks make this
    best-effort; returns False when the SID is unavailable or icacls
    fails — callers must tolerate False.
    """
    try:
        sid = _current_user_sid()
        if not sid:
            return False
        # STALE PROFILE PATH: config.APP_DIR is computed once per process at
        # import. When the folder was created by ANOTHER Windows account (a
        # machine- or OneDrive-synced LocalAppData, a renamed user profile),
        # the saved path's old name no longer exists: icacls then fails with
        # "system cannot find the path", harden_dir returned False and the
        # data folder kept its inherited (other-accounts-readable) ACL
        # forever. /L: rewrites a stale case/display name to the real path
        # segment WITHOUT needing the path to exist (os.path.abspath would
        # rewrite separators, and icacls parses that differently).
        path = _icacls_path(path)
        # FIRST reset to inherited defaults: /inheritance:r only strips
        # INHERITED ACEs, so an explicit "Everyone: read" ACE left on a
        # pre-existing data folder survived the old grant:r and kept the
        # encrypted logs/keystore readable — a real cross-account bypass.
        # /reset replaces explicit ACEs with the parent ACL; the following
        # inheritance:r + two grants then leave exactly user + SYSTEM.
        #
        # THE HARDENING IS APPLIED TO THE FOLDER ONLY — NO '/T'. Measured
        # on this machine: `/reset /T` (recursive) frees every child (0
        # unreadable), and the recursive `/inheritance:r /T /grant:r` that
        # used to follow it leaves every child with an EMPTY DACL (215
        # unreadable, errno 13 on settings.json, the keystore and every
        # .hlog). The same two grants WITHOUT /T give the folder exactly
        # user + SYSTEM (OI)(CI)(F) and leave all 215 files openable,
        # because children keep inheriting from that folder. That is the
        # same reason _repair_grant uses the per-file form exclusively:
        # the recursive code path is neutralised by a filter driver here.
        reset_r = subprocess.run(
            ["icacls", path, "/reset", "/T"],
            capture_output=True, text=True, errors="replace", timeout=20,
            creationflags=0x08000000 if os.name == "nt" else 0)
        cmd = ["icacls", path, "/inheritance:r",
               "/grant:r", f"*{sid}:(OI)(CI)F",
               "/grant:r", "*S-1-5-18:(OI)(CI)F"]
        r = subprocess.run(cmd, capture_output=True, text=True,
                           errors="replace", timeout=20,
                           creationflags=0x08000000 if os.name == "nt" else 0)
        # BOTH calls must succeed: a failed /reset can leave an explicit
        # foreign ACE in place and the old code ignored its return code.
        return reset_r.returncode == 0 and r.returncode == 0
    except Exception:
        return False


def _repair_grant(path, principals=None):
    """Give the data-folder PRINCIPALS control of ONE file (the form that works).

    MEASURED ON THE FIELD MACHINE: `icacls <folder> /reset /T` and even
    `/grant USER:(F) /T` both report "Successfully processed N files" and
    leave every DACL EMPTY - while `icacls <file> /grant USER:(F)` (per
    file, no /T) actually makes the file openable. The recursive forms go
    through a different code path that a filter driver neutralizes here, so
    the repair uses the per-file form exclusively."""
    if os.name != "nt":
        return False
    try:
        import getpass

        want = principals or [
            (os.environ.get("USERNAME") or getpass.getuser()), "SYSTEM"]

        def _aces():
            return _dacl_has_aces(path)[1]

        def _grant(holders):
            ok = True
            for who in holders:
                r = subprocess.run(["icacls", path, "/grant", f"{who}:(F)"],
                                   capture_output=True, text=True, timeout=20,
                                   creationflags=0x08000000)
                ok = ok and r.returncode == 0
            return ok

        # IDEMPOTENT. `icacls /grant` APPENDS an ACE when the principal
        # already has one, so repairing an already-repaired file (or
        # re-hardening after repair) left user + SYSTEM listed TWICE - a
        # 4-ACE DACL where 2 is the contract. Grant only what is missing,
        # and if a pass added nothing but duplicates, collapse to the
        # parent's ACL and grant once.
        if _aces() == len(want):
            return True
        before = _aces()
        ok_all = _grant(want)
        after = _aces()
        if after > len(want):
            # duplicates do not open the file (it was already fine), so
            # normalise to the folder's inherited ACL and grant once more
            subprocess.run(["icacls", path, "/reset"], capture_output=True,
                           text=True, timeout=20,
                           creationflags=0x08000000)
            ok_all = _grant(want) and ok_all
            after = _aces()
        return ok_all and (after >= before or after == len(want))
    except Exception:      # noqa: BLE001 - never break a repair loop
        return False


def empty_dacl_paths(app_dir):
    """Paths under app_dir whose DACL has NO ACEs (nobody can open them).

    HOW THIS HAPPENS: every file created in a protected folder INHERITS the
    empty DACL at creation time and stays locked for good - so a single bad
    ACL makes the app unable to read its OWN settings.json and session logs,
    on that launch and every later one. That is a real, silent failure (the
    user sees "access denied" on their own files), so the app repairs it.

    Read-only. NEVER raises. `app_dir` may be one FILE path when a single
    log is being opened - then only that path is checked.
    """
    out = []
    try:
        if os.path.isfile(app_dir):
            has, n = _dacl_has_aces(app_dir)
            return [app_dir] if (has is True and n == 0) else []
    except Exception:      # noqa: BLE001
        return out
    try:
        cands = []
        for sub in ("", "logs", "reports"):
            base = os.path.join(app_dir, sub) if sub else app_dir
            try:
                names = os.listdir(base)
            except OSError:
                continue
            for n in names:
                full = os.path.join(base, n)
                try:
                    if os.path.isfile(full):
                        cands.append((os.path.getmtime(full), full))
                except OSError:
                    continue
        cands.sort(reverse=True)
        # EVERY file, not the newest 24: the user's whole session history
        # must be readable, and a bounded scan left 180 old logs locked
        # while the report said "access is restored".
        #
        # BOUNDED BY TIME, NOT BY A FILE COUNT. A count cap is the wrong
        # tool here: the job is "find every locked file", so any cap below
        # the folder's real size silently leaves logs locked (measured:
        # with _EMPTY_DACL_SCAN = 512 and 700 files, 188 locked logs were
        # dropped AND the old test still passed, because it only asserted
        # the cap held). The genuine risk the cap was guarding against is
        # a mis-set app_dir walking a huge tree, so the guard is a time
        # budget plus a generous ceiling: normal folders finish in a few
        # milliseconds, a pathological one gives up instead of hanging the
        # startup path.
        _deadline = time.monotonic() + _EMPTY_DACL_SECONDS
        _ceiling = max(1, int(_EMPTY_DACL_SCAN))
        for _i, (_mt, full) in enumerate(cands):
            if _i >= _ceiling or time.monotonic() > _deadline:
                break
            try:
                has, n = _dacl_has_aces(full)
            except OSError:
                # a path the scan cannot even open is not a crash
                continue
            if has is True and n == 0:
                out.append(full)
    except Exception:      # noqa: BLE001 - a diagnostic, never a crash
        return out
    return out


# HOW LONG one scan may spend, and the most files it will ever look at.
#
# The real guarantee is "every file in the app's own folders", so neither
# number may bite in normal use: a folder of a few hundred logs finishes
# in milliseconds, far inside both. They exist only so a MIS-SET app_dir
# (a drive root, a redirected folder) cannot walk a huge tree on the
# startup path. The seconds budget is the effective bound; the ceiling is
# a backstop for an implausibly fast disk.
_EMPTY_DACL_SECONDS = 2.0
_EMPTY_DACL_SCAN = 50000


def repair_inherited_dacls(app_dir, paths=None):
    """Re-inherit the ACLs of files created inside an empty-DACL folder.

    For EACH affected file: `/inheritance:e` asks Windows to recompute its
    ACL from the (already hardened) parent => the user + SYSTEM again.
    `/reset` is used only on the FOLDER so it re-inherits a sane DACL from
    LocalAppData before harden_dir() re-applies the two-principal ACL - the
    order matters, a reset AFTER hardening would undo it.

    Returns the number of files repaired. Never raises.
    """
    if os.name != "nt":
        return 0
    fixed = 0
    try:
        # FOLDER FIRST, AND THE WHOLE TREE: on this machine the FOLDER's
        # own DACL was empty, so /inheritance:e on a file rebuilt the very
        # same empty ACL (it inherits FROM the empty folder). `/reset /T`
        # re-inherits the folder and every child from LocalAppData; only
        # THEN is harden_dir() applied - it re-protects the folder without
        # propagating, so children keep the producer inheritable ACL that
        # makes FUTURE files usable.
        subprocess.run(["icacls", app_dir, "/reset", "/T", "/C"],
                       capture_output=True, text=True, timeout=60,
                       creationflags=0x08000000)
        harden_dir(app_dir)
        empty_dirs = [app_dir] + [os.path.join(app_dir, sub)
                                  for sub in ("logs", "reports")]
        for d in empty_dirs:
            if not os.path.isdir(d):
                continue
            has, n = _dacl_has_aces(d)
            if has is True and n == 0:
                subprocess.run(["icacls", d, "/reset"], capture_output=True,
                               text=True, timeout=20,
                               creationflags=0x08000000)
                harden_dir(app_dir)
        for full in (paths if paths is not None
                     else empty_dacl_paths(app_dir)):
            # PER-FILE GRANT FIRST: it is the only form that changes the
            # DACL on machines with a filter driver (measured). Inherit
            # from the parent as the fallback before giving up.
            if _repair_grant(full):
                has, n = _dacl_has_aces(full)
                if has is False or n > 0:
                    fixed += 1
                    continue
            try:
                r = subprocess.run(["icacls", full, "/inheritance:e"],
                                   capture_output=True, text=True, timeout=20,
                                   creationflags=0x08000000)
                if r.returncode == 0:
                    has, n = _dacl_has_aces(full)
                    if has is False or n > 0:
                        fixed += 1
            except Exception:      # noqa: BLE001 - keep repairing the rest
                continue
    except Exception:      # noqa: BLE001 - never break startup
        pass
    return fixed


def _dacl_security_audit(path, object_type=1):
    """Read the real DACL and return its principals/flags, or None.

    Uses GetNamedSecurityInfoW + the ACL struct, and ConvertSidToStringSidW
    for each standard allow/deny ACE. Returns a dict:
      null (NULL DACL = Everyone full control), count, sids, inherited,
      unknown (non-standard ACE types), corrupt.
    None means the API could not read/parse the descriptor (do not treat
    that as proof of hardening). Never raises."""
    try:
        import struct as _s
        psd = ctypes.c_void_p()
        pdacl = ctypes.c_void_p()
        rc = _advapi32.GetNamedSecurityInfoW(
            str(os.fspath(path)), int(object_type),
            _DACL_SECURITY_INFORMATION, None, None,
            ctypes.byref(pdacl), None, ctypes.byref(psd))
        if rc != 0:
            return None
        try:
            out = {"null": False, "count": 0, "sids": [],
                   "inherited": False, "unknown": [], "corrupt": False}
            if not pdacl.value:
                out["null"] = True
                return out
            acl = ctypes.cast(pdacl, ctypes.POINTER(_ACLHDR))[0]
            if acl.AclSize < ctypes.sizeof(_ACLHDR):
                out["corrupt"] = True
                return out
            raw = ctypes.string_at(pdacl.value, int(acl.AclSize))
            out["count"] = int(acl.AceCount)
            off = ctypes.sizeof(_ACLHDR)
            for _ in range(int(acl.AceCount)):
                if off + 8 > len(raw):
                    out["corrupt"] = True
                    break
                ace_type = raw[off]
                ace_flags = raw[off + 1]
                ace_size = _s.unpack_from("<H", raw, off + 2)[0]
                if ace_size < 8 or off + ace_size > len(raw):
                    out["corrupt"] = True
                    break
                if ace_flags & 0x10:          # INHERITED_ACE
                    out["inherited"] = True
                if ace_type in (0, 1):        # ACCESS_ALLOWED / DENIED
                    sid_ptr = ctypes.c_void_p(
                        pdacl.value + off + 8)
                    sptr = wintypes.LPWSTR()
                    if _advapi32.ConvertSidToStringSidW(
                            sid_ptr, ctypes.byref(sptr)):
                        out["sids"].append(str(sptr.value))
                        try:
                            _kernel32.LocalFree(
                                ctypes.cast(sptr, ctypes.c_void_p))
                        except Exception:  # noqa: BLE001
                            pass
                    else:
                        out["unknown"].append(f"sid-err-{ace_type}")
                else:
                    out["unknown"].append(str(ace_type))
                off += ace_size
            return out
        finally:
            try:
                _kernel32.LocalFree(ctypes.cast(psd, ctypes.c_void_p))
            except Exception:      # noqa: BLE001
                pass
    except Exception:
        return None


def _dacl_has_aces(path):
    """(has_dacl, ace_count) via GetNamedSecurityInfoW - the AUTHORITATIVE
    answer when the text tools disagree (icacls mapping, localization, a
    third-party tool's output). (None, 0) when the API itself fails.

    THE ACE COUNT IS READ FROM THE REAL STRUCT, NOT FROM A BYTE OFFSET.
    An ACL is ``{AclRevision, Sbz1, AclSize, AceCount, Sbz2}``. Earlier
    code read ``raw[4:6]`` (the low half of ``AclSize``) and then
    ``raw[8:12]`` (past the header) and called the result "ACEs"; both are
    noise, and on this machine they reported 503-1314816 ACEs for files
    whose true count is 0 - so ``empty_dacl_paths`` never saw the 215
    unreadable files (settings.json, keystore, every .hlog) that the
    startup warning kept reporting.
    """
    try:
        import ctypes
        from ctypes import wintypes as wt

        class _ACL(ctypes.Structure):
            _fields_ = [("AclRevision", ctypes.c_ubyte),
                        ("Sbz1", ctypes.c_ubyte),
                        ("AclSize", ctypes.c_ushort),
                        ("AceCount", ctypes.c_ushort),
                        ("Sbz2", ctypes.c_ushort)]

        # the module-level PRIVATE DLLs (declared once, below): ctypes.windll
        # hands out the process-wide cached objects, and re-setting argtypes
        # on them per call would fight every other module in this process
        adv, k32 = _advapi32, _kernel32
        DACL_SECURITY_INFORMATION = 4
        SE_FILE_OBJECT = 1
        pdacl = ctypes.c_void_p()
        psd = ctypes.c_void_p()
        rc = adv.GetNamedSecurityInfoW(
            str(os.fspath(path)), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
            None, None, ctypes.byref(pdacl), None, ctypes.byref(psd))
        if rc != 0:
            return None, 0
        try:
            if not pdacl.value:
                # a NULL DACL grants EVERYONE full control - NOT an empty
                # (locked) DACL. Returning (True, 0) called this hardened.
                return None, 0
            acl = ctypes.cast(pdacl, ctypes.POINTER(_ACL))[0]
            return True, int(acl.AceCount)
        finally:
            try:
                k32.LocalFree(psd)
            except Exception:      # noqa: BLE001
                pass
    except Exception:      # noqa: BLE001 - never break a startup check
        return None, 0


def acl_is_hardened(path):
    """True when the real DACL is protected and contains ONLY allow/deny
    ACEs for the current user SID and SYSTEM (no inherited ACEs, no NULL
    DACL, no extra principals, no unknown ACE types, at least one ACE).

    On a readable path the structured API audit is authoritative (locale
    independent). If the API cannot read it (for example a synthetic path
    in a unit test), the icacls output is parsed strictly as a fallback:
    every ACE line's principal must be SYSTEM or the current user, and no
    ':(I)' may appear. A failed API read alone is never proof; a fake path
    with valid-looking icacls output is accepted by the fallback by design
    and is documented as a limitation of that fallback.
    """
    try:
        r = subprocess.run(["icacls", path], capture_output=True, text=True,
                           errors="replace", timeout=10,
                           creationflags=0x08000000 if os.name == "nt" else 0)
        if r.returncode != 0:
            return False
        lines = (r.stdout or "").splitlines()
        if any(":(I)" in ln for ln in lines):
            return False
        audit = _dacl_security_audit(path, 1)   # SE_FILE_OBJECT
        if audit is not None:
            if (audit["null"] or audit["corrupt"] or audit["inherited"]
                    or audit["unknown"] or audit["count"] < 1):
                return False
            allowed = {"S-1-5-18"}
            _sid = _current_user_sid()
            if _sid:
                allowed.add(_sid)
            elif not audit["sids"]:
                return False
            return bool(audit["sids"]) and set(audit["sids"]) <= allowed
        # Fallback for calls the API cannot read (synthetic paths/tests).
        ace_lines = [ln for ln in lines if "(" in ln and ")" in ln]
        if not ace_lines:
            has_dacl, n_aces = _dacl_has_aces(path)
            return has_dacl is True and n_aces == 0
        try:
            import getpass
            _user = (getpass.getuser() or "").lower()
        except Exception:
            _user = (os.environ.get("USERNAME") or "").lower()
        _dom = (os.environ.get("USERDOMAIN") or "").lower()
        _sid_now = (_current_user_sid() or "").lower()
        allowed_names = {"system", "nt authority\\system"}
        if _user:
            allowed_names.add(_user)
            if _dom:
                allowed_names.add(_dom + "\\" + _user)
        for ln in ace_lines:
            stripped = ln.strip()
            if not stripped:
                continue
            rest = stripped
            if stripped.startswith(str(path)):
                rest = stripped[len(str(path)):].strip()
            if ":" not in rest:
                return False
            principal, flags = rest.rsplit(":", 1)
            principal = principal.strip().lower()
            if not principal or "(" not in flags or ")" not in flags:
                return False
            if principal not in allowed_names and principal not in (
                    "s-1-5-18", "*s-1-5-18"):
                if principal.startswith("*s-1-") and _sid_now \
                        and principal[1:] == _sid_now:
                    continue
                if _user and principal.endswith("\\" + _user):
                    continue
                return False
        return True
    except Exception:
        return False


# ------------------------------------------- registry-key ACL hardening
# The split-key halves live in HKCU\Software\HookIP. A default HKCU key
# still carries inherited ACEs that let other accounts of the machine
# (e.g. other admin users) read the wrapped blobs — the same
# cross-account hole the data-folder ACL hardening already closes for
# the folder half. Both halves must be locked to the SAME two
# principals: the current user and SYSTEM.
_SE_REGISTRY_KEY = 4        # SE_REGISTRY_KEY in SE_OBJECT_TYPE (1 would
                            # be SE_FILE_OBJECT — wrong object type fails
                            # with ERROR_PATH_NOT_FOUND)
_DACL_SECURITY_INFORMATION = 0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION = 0x00080000
_KEY_ALL_ACCESS = 0x000F003F
_GRANT_ACCESS = 1
_CONTAINER_INHERIT_ACE = 0x00000002
_TRUSTEE_IS_SID = 0

class _TRUSTEE_W(ctypes.Structure):
    _fields_ = [("pMultipleTrustee", ctypes.c_void_p),
                ("MultipleTrusteeOperation", ctypes.c_int),
                ("TrusteeForm", ctypes.c_int),
                ("Trustee", ctypes.c_void_p)]

class _ACLHDR(ctypes.Structure):
    _fields_ = [("AclRevision", wintypes.BYTE),
                ("Sbz1", wintypes.BYTE),
                ("AclSize", wintypes.WORD),
                ("AceCount", wintypes.WORD),
                ("Sbz2", wintypes.WORD)]

_advapi32.SetNamedSecurityInfoW.argtypes = [
    wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
_advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD
_advapi32.GetNamedSecurityInfoW.argtypes = [
    wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
    ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
    ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
_advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
_advapi32.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR,
                                             ctypes.POINTER(ctypes.c_void_p)]
_advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL
_advapi32.GetLengthSid.argtypes = [ctypes.c_void_p]
_advapi32.GetLengthSid.restype = wintypes.DWORD


def _key_reg_full_path():
    """The key path in Get/SetNamedSecurityInfoW form — for SE_REGISTRY_KEY
    the documented name is the abbreviated root (CURRENT_USER\\...), NOT
    HKEY_CURRENT_USER\\... (which fails with ERROR_PATH_NOT_FOUND).
    Returns None when the path is NOT the real default (tests patch it
    elsewhere — their throwaway keys are never ACL-rewritten)."""
    if _KEY_REGISTRY_PATH != r"Software\HookIP":
        return None
    return "CURRENT_USER\\" + _KEY_REGISTRY_PATH


def _build_key_dacl(sid_str):
    """Build a raw ACL buffer with exactly two ACCESS_ALLOWED ACEs —
    current-user SID and SYSTEM — both KEY_ALL_ACCESS, both
    CONTAINER_INHERIT (subkeys inherit). Returns (buffer, size) or None.

    The DACL binary layout is stable and well-documented: ACL header
    (8 bytes) followed by ACCESS_ALLOWED_ACEs (4-byte header + mask +
    SID, 4-byte aligned). Used instead of SetEntriesInAclW, which
    rejected SID-form trustees (ERROR_INVALID_PARAMETER) on this build
    — and a hand-built DACL is verifiable byte for byte."""
    try:
        sids = []
        for sid in (sid_str, "S-1-5-18"):
            psid = ctypes.c_void_p()
            if not _advapi32.ConvertStringSidToSidW(sid, ctypes.byref(psid)):
                return None
            n = _advapi32.GetLengthSid(psid)
            if not n:
                return None
            sids.append(ctypes.string_at(psid, n))
        total = 8
        aces = []
        for sb in sids:
            n = 8 + len(sb)
            pad = (4 - (n % 4)) % 4
            aces.append((sb, n + pad))
            total += n + pad
        buf = bytearray(total)
        # ACL header layout: AclRevision(0), Sbz1(1), AclSize(2-3),
        # AceCount(4-5), Sbz2(6-7) — an AceCount/AclSize swap makes the
        # ACL INVALID, and an invalid DACL denies EVERYONE (self-lockout)
        buf[0] = 2                       # ACL_REVISION
        buf[2], buf[3] = total & 0xFF, (total >> 8) & 0xFF
        buf[4], buf[5] = 2, 0            # AceCount = 2
        # buf[1] and buf[6..7] (Sbz1/Sbz2) stay 0
        off = 8
        for sb, ace_total in aces:
            # ACCESS_ALLOWED_ACE: type 0, CONTAINER_INHERIT_ACE,
            # KEY_ALL_ACCESS
            buf[off], buf[off + 1] = 0, _CONTAINER_INHERIT_ACE
            buf[off + 2], buf[off + 3] = (ace_total & 0xFF,
                                          (ace_total >> 8) & 0xFF)
            buf[off + 4:off + 8] = _pack_u32(0xF003F)
            buf[off + 8:off + 8 + len(sb)] = sb
            off += ace_total
        return bytes(buf), total
    except Exception:
        return None


def _pack_u32(v):
    import struct as _s
    return _s.pack("<I", v)


def _read_key_dacl_snapshot(full):
    """Raw bytes of the key's current DACL (for rollback), or None when
    the DACL cannot be read (owner rights make that unlikely)."""
    sd = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    try:
        err = _advapi32.GetNamedSecurityInfoW(
            full, _SE_REGISTRY_KEY, _DACL_SECURITY_INFORMATION,
            None, None, ctypes.byref(dacl), None, ctypes.byref(sd))
        if err != 0 or not dacl:
            return None
        hdr = ctypes.cast(dacl, ctypes.POINTER(_ACLHDR)).contents
        return ctypes.string_at(dacl, hdr.AclSize)
    except Exception:
        return None
    finally:
        if sd:
            _kernel32.LocalFree(sd)


def _key_write_probe():
    """True when this process can still SET and QUERY values on the key
    (the post-write lockout probe). Owner rights guarantee DACL access,
    but NOT value access — exactly what a broken DACL would kill."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _KEY_REGISTRY_PATH,
                            0, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE) as k:
            winreg.QueryValueEx(k, _KEY_REGISTRY_VALUE)
        return True
    except FileNotFoundError:
        return True               # value absent is fine — access worked
    except OSError:
        return False


_key_acl_fail_reason = None     # why the last hardening attempt failed
                                # (surfaced in diagnostics: the wild log
                                # showed a machine where the WARN
                                # 'key registry ACL default — retry on
                                # next start' recurred every session with
                                # no reason anywhere)


def key_acl_fail_reason():
    """Why the last per-process hardening attempt failed (None when it
    succeeded or never ran). Read-only for callers."""
    return _key_acl_fail_reason


def harden_key_reg_acl(record=None):
    """Lock HKCU/Software/HookIP down to the current user + SYSTEM.

    ONE atomic SetNamedSecurityInfoW call with a PROTECTED DACL that is
    our hand-built two-ACE ACL — the new DACL is written wholesale, so
    the old DACL cannot survive half-applied, and the call is skipped
    entirely if either SID cannot be resolved (an empty DACL — a
    lockout — can therefore never be written). No admin needed: the key
    belongs to the current user. ROLLBACK: the previous DACL is
    snapshotted first, and immediately after the write a real read+write
    probe runs — any failure restores the snapshot (owner rights always
    keep DACL access, so the restore cannot itself be locked out).
    Best-effort; returns False on any failure — callers must tolerate
    False (default ACL = only the pre-existing risk, never a lockout).
    record: optional list — human-readable failure reasons are appended
    (the bool return type is unchanged for every caller)."""
    def _why(msg):
        global _key_acl_fail_reason
        _key_acl_fail_reason = msg
        if record is not None:
            record.append(msg)
        return False
    full = _key_reg_full_path()
    if not full:
        return _why("key path unavailable (test path)")
    sid = _current_user_sid()
    if not sid:
        return _why("current-user SID could not be resolved")
    try:
        # only harden a key that HAS the key-material value: probing
        # below queries it, and hardening an unrelated key is pointless
        try:
            _reg_get(_KEY_REGISTRY_VALUE)
        except OSError:
            return _why("key material value not present yet")
        snapshot = _read_key_dacl_snapshot(full)
        if snapshot is None:
            return _why("DACL snapshot unavailable — refusing to write "
                        "without rollback")
        built = _build_key_dacl(sid)
        if not built:
            return _why("ACE construction failed (SID ambiguity)")
        dacl_buf, _size = built
        keep = ctypes.create_string_buffer(dacl_buf, _size)
        err = _advapi32.SetNamedSecurityInfoW(
            full, _SE_REGISTRY_KEY, _DACL_SECURITY_INFORMATION |
            _PROTECTED_DACL_SECURITY_INFORMATION,
            None, None, ctypes.cast(keep, ctypes.c_void_p), None)
        if err != 0:
            return _why(f"SetNamedSecurityInfoW failed (code {err}) — "
                        "security software or a managed policy may be "
                        "reverting registry ACLs")
        if _key_write_probe():
            global _key_acl_fail_reason
            _key_acl_fail_reason = None
            return True
        # the new DACL locked our own values out — restore the old one
        # (owner rights keep DACL write access through ANY DACL)
        snap_buf = ctypes.create_string_buffer(snapshot, len(snapshot))
        _advapi32.SetNamedSecurityInfoW(
            full, _SE_REGISTRY_KEY, _DACL_SECURITY_INFORMATION,
            None, None, ctypes.cast(snap_buf, ctypes.c_void_p), None)
        return _why("hardened DACL locked our own access out — rolled "
                    "back (managed-policy interference is likely)")
    except Exception as exc:   # noqa: BLE001 — never break crypto init
        return _why(f"unexpected failure ({type(exc).__name__})")


def key_acl_is_hardened():
    """True when the key registry DACL is protected, has no inherited or
    unknown ACEs, no NULL DACL, and consists of EXACTLY the current user
    SID + S-1-5-18 (SYSTEM) allow/deny ACEs. Reports only; never writes."""
    full = _key_reg_full_path()
    if not full:
        return None            # not applicable (e.g. tests) — not False
    try:
        audit = _dacl_security_audit(full, _SE_REGISTRY_KEY)
        if audit is None:
            return False
        if (audit["null"] or audit["corrupt"] or audit["inherited"]
                or audit["unknown"] or audit["count"] != 2):
            return False
        sid = _current_user_sid()
        if not sid:
            return False
        return (sorted(audit["sids"]) == sorted({sid, "S-1-5-18"}))
    except Exception:
        return False


_key_acl_attempted = False


def _harden_key_acl_once():
    """One best-effort hardening attempt per process, only for the real
    key path; failures are silent (the default ACL is the status quo).
"""
    global _key_acl_attempted
    if _key_acl_attempted or _key_reg_full_path() is None:
        return
    _key_acl_attempted = True
    harden_key_reg_acl()


# ------------------------------------------------- entropy upgrade

def _legacy_plaintext(line, magic):
    """The decrypted str when `line` decrypts ONLY with the legacy
    static entropy — i.e. it still needs an entropy upgrade.

    None for: current-key blobs (nothing to do), foreign/plaintext/blank
    input, corrupt blobs, and when this session itself runs on the legacy
    entropy (legacy and current are then the same key — no decision is
    possible). Costs one failed current-key attempt and one legacy
    decrypt; the caller re-encrypts the result without re-decrypting
    (the old check+decrypt path cost twice that)."""
    if not isinstance(line, str):
        return None
    line = line.strip()
    if not line.startswith(magic):
        return None
    try:
        blob = base64.b64decode(line[len(magic):], validate=True)
    except Exception:
        return None
    _load_key()
    ent, entbuf, entn = _make_key_entropy()
    try:
        if _unprotect_once(blob, ent) is not None:
            return None           # already encrypted with the current key
    finally:
        _drop_key_entropy(entbuf, entn)
    if _legacy_fallback:
        return None               # this session cannot tell legacy apart
    out = _unprotect_once(blob, _LEGACY_BLOB)
    if out is None:
        return None
    # pre-padding blobs have no tail to strip; padded ones do
    return _unpad_plain(out).decode("utf-8", "replace")


def _needs_upgrade(line, magic):
    """For a single guarded line/blob: True = written with the legacy
    static entropy and should be re-encrypted. Foreign/plaintext/blank
    and corrupt lines are False (left exactly as they are)."""
    return _legacy_plaintext(line, magic) is not None


def settings_needs_entropy_upgrade(path):
    """True when the settings file still holds a legacy-entropy HKCFG1:
    blob — fixing it is one plain save (Config.save re-encrypts whole)."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return _needs_upgrade(fh.read(), CFG_MAGIC)
    except OSError:
        return False


def upgrade_entropy(log_dir, exclude=None):
    """Re-encrypt legacy-entropy lines inside .hlog files, in place.

    Runs once per file: the first encrypted line is probed — a file with
    no legacy blob costs one DPAPI attempt and is skipped (cheap repeat
    runs). Upgraded files are rewritten atomically (tmp + os.replace);
    a crash leaves the original intact and the rerun redoes it.
    Never raises; locked files are skipped. Returns (files, lines).

    exclude: basename to SKIP (the CURRENT session's .hlog) — the
    rewrite is read-modify-write, and the logger appends to that file
    concurrently; the rest of the run is safe on a background thread
    (each file is atomic, locked files are skipped, rerun completes)."""
    if not os.path.isdir(log_dir):
        return (0, 0)
    files_done = lines_done = 0
    try:
        names = sorted(n for n in os.listdir(log_dir) if n.endswith(".hlog"))
    except OSError:
        return (0, 0)
    for name in names:
        if exclude and name == exclude:
            continue
        path = os.path.join(log_dir, name)
        tmp = path + ".upg"
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
            # probe the FIRST and the LAST encrypted line (a file mixing
            # current and legacy lines — e.g. after a merge whose source
            # was skipped — may only carry legacy blobs at the tail;
            # blank lines ahead of the first must not mask a legacy file)
            enc = [ln for ln in lines if ln.startswith(LOG_MAGIC)]
            if not enc:
                continue
            if _needs_upgrade(enc[0], LOG_MAGIC) or \
                    _needs_upgrade(enc[-1], LOG_MAGIC):
                pass                        # legacy blob present: rewrite
            else:
                continue                    # all-current file: skip cheap
            out = []
            for ln in lines:
                # rewrite ONLY blobs still on the legacy static entropy —
                # already-current lines are left byte-identical
                v = _legacy_plaintext(ln, LOG_MAGIC) if ln.startswith(LOG_MAGIC) \
                    else None
                if v is not None:
                    out.append(encrypt_line(v))
                    lines_done += 1
                    continue
                out.append(ln)   # current / blank / foreign / unreadable stay
            with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
                fh.write("\n".join(out) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
            files_done += 1
        except Exception:  # noqa: BLE001 — the upgrade must never crash startup
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
    return (files_done, lines_done)


# --------------------------------------------------------- migration
_MARKER_RE = re.compile(r"^# migrated .+ sha256=([0-9a-f]{64})$")


def is_marker(text):
    """True when text (a decrypted or plaintext log line) is a migration
    idempotency marker: '# migrated <basename> sha256=<hex>'. Public so
    callers (and tests) classify marker lines without reaching into the
    private regex."""
    return isinstance(text, str) and bool(_MARKER_RE.match(text.strip()))


def _has_marker(lines, src_sha):
    """True when one of the (encrypted) .hlog lines decrypts to an
    idempotency marker carrying the same source-file sha256."""
    for ex in lines:
        v = decrypt_line(ex)
        # is_marker(v) implies v is a plain str (UNREADABLE/None are
        # falsy/non-str) — but proving that to a checker needs the str
        # test spelled out here too
        if isinstance(v, str) and is_marker(v):
            # is_marker(v) implies v.strip() matches, but spell the match
            # result out for the checker (match() can return None)
            m = _MARKER_RE.match(v.strip())
            if m is not None and m.group(1) == src_sha:
                return True
    return False


def _decode_legacy(raw):
    """utf-8, then cp1252 (smart quotes/dashes), then latin-1 (cannot
    fail) — plain latin-1 would mangle cp1252's 0x80-0x9F bytes into
    control characters."""
    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1")   # unreachable; latin-1 never fails


def migrate_plaintext_logs(log_dir, budget_bytes=MIGRATE_BUDGET_BYTES):
    r"""Encrypt legacy .log files (older versions wrote plaintext).

    BOUNDED WORK PER CALL — THE "STUCK DURING LOADING" FIX. This runs on
    the MAIN THREAD before the window is usable, and every legacy line
    costs ONE DPAPI call. Measured on this machine: 1.272 ms per line, so
    a single 1299-line legacy .log = 2.5 s and a 5 MB one = 13.3 s, with
    up to 200 files in the folder. The old loop converted EVERY file,
    every launch, before the logger opened - a user with months of old
    plaintext logs saw a splash that never moved (no event-loop turns, no
    frames) and reasonably called it hung.

    Files are now claimed until `budget_bytes` of source text has been
    handled; the rest stay as they are and are picked up by the NEXT
    caller (the background guard thread, then the next launch). The same
    idempotent claim/marker protocol makes a partial pass safe: a file is
    either unconverted (still .log/.migrating) or converted with its
    marker, never half.

    Per file: read BINARY, decode utf-8 -> cp1252 -> latin-1 (so
    non-UTF-8 bytes survive instead of being 'replace'-altered), split
    on "\n" only (splitlines() would also break on \x0c/\x1c-\x1e
    page/separator controls), normalize CRLF, encrypt line-by-line.

    Crash/lock safety: the source .log is first CLAIMED by renaming it
    to foo.log.migrating — if that rename fails (AV/OneDrive lock), the
    file is skipped and nothing is written. The .migrating file is then
    read, merged into foo.hlog (as the last lines, followed by ONE
    encrypted idempotency marker "# migrated <original file name>
    sha256=<hex of the raw source bytes>"), foo.hlog is rewritten
    atomically via temp + os.replace, and the .migrating file is
    deleted LAST. If that final delete fails, a rerun finishes the
    leftover foo.log.migrating instead of ignoring it: the existing
    .hlog is scanned for a marker with the same sha256 — found means
    the merge already happened, so the merge is skipped, the claim is
    deleted and the file counts as converted (NO duplicate lines;
    fresh .log claims never need the scan). If foo.hlog exists but
    cannot be READ (AV lock), the whole file is aborted with the claim
    left in place for the next run — an unreadable .hlog is never
    overwritten. Leftover claims are processed BEFORE their .log, and
    a .log whose claim still exists after that pass is skipped until
    the next run. An existing foo.hlog is NEVER overwritten.

    Concurrency note: the atomic replace covers only the rewrite, not
    concurrent appends — migration must run BEFORE the logger opens
    any .hlog files, or lines appended in between are lost.

    Returns (converted, total). Best-effort; locked files are skipped.
    """
    if not os.path.isdir(log_dir):
        return (0, 0)
    converted = total = 0
    try:
        names = os.listdir(log_dir)
    except OSError:
        return (0, 0)
    # leftover claims FIRST (their .log must not be claimed while the
    # claim from an unfinished pass is still in place), then fresh .log
    leftovers = [n for n in names if n.endswith(".log.migrating")]
    logs = [n for n in names if n.endswith(".log")]
    # THE MAIN-THREAD BUDGET (see the docstring). `budget_bytes <= 0`
    # means "no limit", the pre-fix behavior, kept for tests and any
    # caller that is not the launch path.
    spent = 0
    for name in leftovers + logs:
        is_leftover = name.endswith(".log.migrating")
        if budget_bytes and budget_bytes > 0 and spent >= budget_bytes:
            # NOTHING CLAIMED, NOTHING HALF-DONE: the file is untouched
            # and the next caller (background guard / next launch) sees
            # exactly the same state this call did.
            break
        if is_leftover:
            migrating = os.path.join(log_dir, name)
            base = migrating[:-len(".migrating")]      # ...\foo.log
            dst = (base[:-4] if base.endswith(".log") else base) + ".hlog"
            # marker carries the BASENAME only — an absolute path would
            # leak the folder layout into the (decrypted) log and break
            # marker matching after the folder moves
            orig_name = os.path.basename(base)
            src = None              # never referenced on the leftover path
        else:
            src = os.path.join(log_dir, name)
            dst = src[:-4] + ".hlog"
            migrating = src + ".migrating"
            orig_name = name
        try:
            if budget_bytes and budget_bytes > 0 and not is_leftover:
                # a file larger than what is left of the budget would
                # blow it on its own: leave it whole for the next pass
                try:
                    # a leftover claims its `.migrating` file instead, and
                    # `src` is None there - the budget clause only ever
                    # applies to the fresh `.log` path, so say that instead
                    # of handing os.path.getsize a None
                    if src is not None and os.path.getsize(src) > budget_bytes - spent:
                        continue
                except OSError:
                    continue
        except (OSError, TypeError):
            continue
        tmp = dst + ".mig"
        try:
            if is_leftover:
                if not os.path.exists(migrating):
                    continue        # vanished since listdir; nothing to do
                total += 1          # leftovers count like fresh sources
            else:
                # a .log whose claim still exists (unfinished leftover
                # pass above) is skipped THIS run — the second rename
                # must not clobber the existing claim
                if os.path.exists(migrating):
                    continue
                total += 1
                # THE CLAIM: rename first, so a locked source (AV or
                # OneDrive holding the .log) fails the rename and the file
                # is skipped with NOTHING written — the .hlog is never
                # appended for a source that could not be claimed, so a
                # lock can never duplicate lines. From here on the
                # plaintext lives only in the claim file.
                os.replace(os.path.join(log_dir, name), migrating)
            with open(migrating, "rb") as fh:
                raw = fh.read()
            src_sha = hashlib.sha256(raw).hexdigest()   # over the RAW bytes
            spent += len(raw)                            # see budget_bytes

            # read the existing .hlog FIRST and settle the leftover-marker
            # case BEFORE any decode/encrypt work — a claim whose merge
            # already happened needs neither the .hlog scan nor the merge
            # (reordering per review), and an UNREADABLE .hlog (AV lock) must
            # abort before anything is encrypted or replaced
            existing = []
            if os.path.exists(dst):
                with open(dst, "r", encoding="utf-8", errors="replace") as fh:
                    existing = fh.read().splitlines()
                if is_leftover and _has_marker(existing, src_sha):
                    # merge already happened on an earlier run — just
                    # finish the claim cleanup
                    os.remove(migrating)
                    converted += 1
                    continue
                if existing and not existing[-1].strip():
                    existing = existing[:-1]   # drop trailing blank for join

            text = _decode_legacy(raw)
            had_trailing_nl = text.endswith("\n")
            lines = text.split("\n")
            if had_trailing_nl:
                lines = lines[:-1]

            out = []
            for ln in lines:
                if ln.endswith("\r"):
                    ln = ln[:-1]      # normalize CRLF from Windows text files
                if not ln.strip() or ln.startswith(LOG_MAGIC):
                    out.append(ln)          # blanks / already-encrypted stay
                    continue
                out.append(encrypt_line(ln))

            # idempotency marker: last line of the migrated block
            marker = encrypt_line(
                f"# migrated {orig_name} sha256={src_sha}")
            combined = existing + out + [marker]
            with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
                fh.write("\n".join(combined) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, dst)
            # claim file is deleted LAST — after the encrypted copy is
            # durable. If this delete fails (AV lock), the leftover
            # .migrating is finished on the next run via the marker.
            os.remove(migrating)
            converted += 1
        except Exception:  # noqa: BLE001 — migration must never crash startup
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
    return (converted, total)



# ------------------------------------------------- plaintext hygiene sweep
_SWEEP_FILES = ("winhttp_backup.txt",)   # legacy SNIper-era leftovers


def sweep_plaintext(app_dir):
    """Delete known plaintext leftovers the current code never reads.

    Threat model: an infostealer bulk-copies folders and greps them. Every
    plaintext byte HookIP ever wrote still lying around is a free find even
    after everything else is encrypted. Best-effort, never raises; returns
    the basenames it removed (for the session log).

    Currently swept:
    - winhttp_backup.txt        (older version's plaintext winhttp dump)
    - settings.json.*.tmp       (stale atomic-save temp files; encrypted
                                 content, but hygiene)
    - %TEMP% hookip_toast_*.ps1 (LEGACY litter only — the current
                                 notifier passes its script via
                                 -EncodedCommand and touches no disk;
                                 the 24 h age guard keeps a still-
                                 running OLD build's live script safe)
    """
    import glob as _glob
    import time as _time
    removed = []
    for name in _SWEEP_FILES:
        p = os.path.join(app_dir, name)
        try:
            if os.path.isfile(p):
                os.remove(p)
                removed.append(name)
        except OSError:
            pass
    try:
        # .tmp files are the atomic-save staging files of Config.save:
        # a background sweep deleting the one a save is about to
        # os.replace() would make that save fail. Only sweep ones older
        # than 60 s — a live temp cannot be that old.
        tmp_cut = _time.time() - 60
        for p in _glob.glob(os.path.join(app_dir, "settings.json.*.tmp")):
            try:
                if os.path.getmtime(p) >= tmp_cut:
                    continue
                os.remove(p)
                removed.append(os.path.basename(p))
            except OSError:
                pass
    except OSError:
        pass
    try:
        tmpdir = os.environ.get("TEMP") or os.path.join(
            os.path.expanduser("~"), "AppData", "Local", "Temp")
        day_ago = _time.time() - 86400
        # SCANDIR, not glob: %TEMP% can hold tens of thousands of entries;
        # glob built a full match list before filtering, adding ~100 ms to
        # every launch. One pass with a prefix/suffix test is bounded by the
        # files we actually own.
        with os.scandir(tmpdir) as it:
            for ent in it:
                if not (ent.name.startswith("hookip_toast_")
                        and ent.name.endswith(".ps1")):
                    continue
                try:
                    if ent.is_file() and ent.stat().st_mtime < day_ago:
                        os.remove(ent.path)
                        removed.append(ent.name)
                except OSError:
                    pass
    except OSError:
        pass
    return removed
