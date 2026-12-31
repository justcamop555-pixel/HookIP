"""Injected into every test process by tests/run_all.py (PYTHONPATH).

THE TEST BATTERY MUST NOT TOUCH THE NETWORK.

Measured: tests/test_diagupload.py restored urllib.request.urlopen to a
STUB instead of the real function, and the stub outlived its file. Later
suites then posted to the PRODUCTION diagnostics table - test_diag_stuck.py
alone made 3 real inserts - and the live project filled with
"a firewalled resolver is unreachable", a string that exists only in that
test file.

A per-file discipline was already broken once, so this is the backstop:
here a connection attempt raises immediately. A suite that needs a fake
server uses a loopback socket, which stays allowed.
"""
import os
import socket
import sys

# WinInet traffic bypasses the Python socket guard above, so the Rust update
# checker's network fetch is disabled by default for every battery process.
# test_update_native.py enables it deliberately and stubs the Rust fetch; the
# post-publish live checker runs outside the battery and uses the native path.
os.environ.setdefault("HOOKIP_UPDATE_NATIVE", "0")

_LOCAL = ("127.0.0.1", "::1", "localhost", "0.0.0.0", "::")
_orig_connect = socket.socket.connect
_orig_connect_ex = socket.socket.connect_ex


def _is_local(addr):
    try:
        host = addr[0] if isinstance(addr, (tuple, list)) else addr
    except Exception:      # noqa: BLE001
        return False
    if isinstance(host, bytes):
        host = host.decode("latin-1", "replace")
    return str(host) in _LOCAL


def _blocked(addr):
    if _is_local(addr):
        return False
    raise OSError(
        f"the test suite tried to reach {addr!r} - the battery must never "
        "touch the network. Use a loopback socket or a stub instead.")


def _connect(self, addr, *a, **k):
    _blocked(addr)
    return _orig_connect(self, addr, *a, **k)


# The uploader refuses to post when it sees THIS marker, which closes the
# remaining hole: diagupload binds urllib.request.urlopen at call time, so a
# suite that leaves a stub behind can otherwise send real rows to the
# production table (measured: 12 rows attributed to "users").
def _connect_ex(self, addr, *a, **k):
    _blocked(addr)
    return _orig_connect_ex(self, addr, *a, **k)


setattr(_connect, "_hookip_test_block", True)
setattr(_connect_ex, "_hookip_test_block", True)
socket.socket.connect = _connect
socket.socket.connect_ex = _connect_ex

# NOTE: urllib.request is deliberately NOT imported or patched here. A test
# process must import exactly what the suite imports (several suites assert
# that importing hookip.app pulls no heavy stdlib module), and _send's own
# guard above is what refuses a real post. The socket block is the backstop
# for everything else.

# THE DATA-GUARD KEY BACKSTOP RIDES THIS SAME FILE. Python imports only the
# FIRST sitecustomize on sys.path, and run_all.py puts this folder first: the
# key-isolation hook in ../_keyiso/sitecustomize.py (written by run_all.py at
# suite start) was therefore NEVER loaded. Measured with the runner's own
# PYTHONPATH order: hookip.dataguard._KEY_REGISTRY_PATH stayed
# "Software\\HookIP" - the user's REAL key - while the reversed order
# answered "Software\\HookIPTest\\SuiteBackstop". Executing the sibling file
# here installs BOTH backstops in every suite process; it imports nothing
# heavy at startup (its temp dir is created only when dataguard is imported).
def _load_key_isolation():
    import os
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(os.path.dirname(here), "_keyiso", "sitecustomize.py")
    try:
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        ns = {"__name__": "_hookip_key_isolation", "__file__": path}
        exec(compile(src, path, "exec"), ns)
    except Exception:          # noqa: BLE001 - a backstop must never raise
        pass


_load_key_isolation()
