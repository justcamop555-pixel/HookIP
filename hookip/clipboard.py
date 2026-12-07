"""Native Windows clipboard write with a bounded retry.

Tk clipboard_append runs synchronously on the UI thread and retries an
OpenClipboard that another process holds. Copying a full log could freeze
the whole window for seconds. This helper opens/empties/sets the clipboard
through Win32 directly, so callers can run it on a worker; a busy clipboard
fails after a bounded wait instead of wedging Tk.
"""
import os
import time


def set_text(text, timeout=1.5):
    """Put `text` on the Windows clipboard. True on success. Never raises."""
    if os.name != "nt":
        return False
    try:
        import ctypes
        from ctypes import wintypes as wt
        from ctypes import c_void_p, c_size_t
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        user32.OpenClipboard.argtypes = [wt.HWND]
        user32.OpenClipboard.restype = wt.BOOL
        user32.EmptyClipboard.restype = wt.BOOL
        user32.CloseClipboard.restype = wt.BOOL
        user32.SetClipboardData.argtypes = [wt.UINT, wt.HANDLE]
        user32.SetClipboardData.restype = wt.HANDLE
        kernel32.GlobalAlloc.argtypes = [wt.UINT, c_size_t]
        kernel32.GlobalAlloc.restype = wt.HANDLE
        kernel32.GlobalLock.argtypes = [wt.HANDLE]
        kernel32.GlobalLock.restype = c_void_p
        kernel32.GlobalUnlock.argtypes = [wt.HANDLE]
        kernel32.GlobalFree.argtypes = [wt.HANDLE]
        # UTF-16LE text plus its terminator (bytes(2), never a literal NUL
        # in this source file: a stray NUL byte makes Python refuse to
        # import the module)
        data = str(text).encode("utf-16-le") + bytes(2)
        deadline = time.monotonic() + max(0.1, float(timeout))
        opened = False
        while time.monotonic() < deadline:
            if user32.OpenClipboard(None):
                opened = True
                break
            time.sleep(0.03)
        if not opened:
            return False
        hmem = None
        try:
            if not user32.EmptyClipboard():
                return False
            hmem = kernel32.GlobalAlloc(0x0002, len(data))  # GMEM_MOVEABLE
            if not hmem:
                return False
            ptr = kernel32.GlobalLock(hmem)
            if not ptr:
                return False
            try:
                ctypes.memmove(ptr, data, len(data))
            finally:
                kernel32.GlobalUnlock(hmem)
            if not user32.SetClipboardData(13, hmem):  # CF_UNICODETEXT
                return False
            hmem = None       # clipboard owns the block now
            return True
        finally:
            if hmem:
                try:
                    kernel32.GlobalFree(hmem)
                except Exception:
                    pass
            try:
                user32.CloseClipboard()
            except Exception:
                pass
    except Exception:
        return False
