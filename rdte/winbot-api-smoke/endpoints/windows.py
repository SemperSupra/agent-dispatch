"""
WinBot Window Management Endpoints
List windows and focus windows — mirrors WineBot's /windows and /windows/focus.
"""

import ctypes
import sys
from ctypes import wintypes

from fastapi import HTTPException

# ============================================================
# Win32 API definitions for window enumeration
# ============================================================
SW_RESTORE = 9
SW_SHOW = 5
RECT = wintypes.RECT


class _NativeWindowAPI:
    """Explicit Win32 ABI; constructing this object grants no control authority."""

    def __init__(self, dll, callback_factory):
        # HWND and LPARAM are pointer-width; BOOL is a Win32 integer, not
        # ctypes.c_bool. See Microsoft Win32 EnumWindows and Windows Data Types.
        self.EnumWindowsProc = callback_factory(
            wintypes.BOOL, wintypes.HWND, wintypes.LPARAM
        )
        signatures = {
            "EnumWindows": ([self.EnumWindowsProc, wintypes.LPARAM], wintypes.BOOL),
            "GetWindowTextW": ([wintypes.HWND, wintypes.LPWSTR, ctypes.c_int], ctypes.c_int),
            "GetWindowTextLengthW": ([wintypes.HWND], ctypes.c_int),
            "IsWindowVisible": ([wintypes.HWND], wintypes.BOOL),
            "GetWindowRect": ([wintypes.HWND, ctypes.POINTER(RECT)], wintypes.BOOL),
            "SetForegroundWindow": ([wintypes.HWND], wintypes.BOOL),
            "GetForegroundWindow": ([], wintypes.HWND),
            "ShowWindow": ([wintypes.HWND, ctypes.c_int], wintypes.BOOL),
            "GetWindowThreadProcessId": ([wintypes.HWND, wintypes.LPDWORD], wintypes.DWORD),
            "GetClassNameW": ([wintypes.HWND, wintypes.LPWSTR, ctypes.c_int], ctypes.c_int),
        }
        for name, (argtypes, restype) in signatures.items():
            function = getattr(dll, name)
            function.argtypes = argtypes
            function.restype = restype
            setattr(self, name, function)


def _load_native_api():
    # Health/UI can run on a source-qualification host without pretending
    # that host has a Windows desktop. Never use a simulated backend here.
    if sys.platform != "win32":
        return None
    try:
        return _NativeWindowAPI(
            ctypes.WinDLL("user32", use_last_error=True), ctypes.WINFUNCTYPE
        )
    except (AttributeError, OSError):
        return None


_native_api = _load_native_api()


def _require_native():
    if _native_api is None:
        raise HTTPException(status_code=503, detail={
            "code": "WINDOWS_BACKEND_UNAVAILABLE",
            "backend": "win32",
            "action_performed": False,
        })
    return _native_api


def _get_all_windows():
    """Enumerate all visible windows with titles."""
    api = _require_native()
    windows = []
    callback_errors = []

    def callback(hwnd, lparam):
        try:
            if api.IsWindowVisible(hwnd):
                length = api.GetWindowTextLengthW(hwnd)
                if length > 0:
                    buf = ctypes.create_unicode_buffer(length + 1)
                    api.GetWindowTextW(hwnd, buf, length + 1)
                    title = buf.value
                    if title:
                        rect = RECT()
                        if not api.GetWindowRect(hwnd, ctypes.byref(rect)):
                            raise OSError("GetWindowRect failed")
                        windows.append({
                            "handle": hex(hwnd),
                            "title": title,
                            "visible": True,
                            "rect": {
                                "left": rect.left,
                                "top": rect.top,
                                "right": rect.right,
                                "bottom": rect.bottom,
                                "width": rect.right - rect.left,
                                "height": rect.bottom - rect.top,
                            }
                        })
            return True
        except Exception as error:
            # ctypes does not propagate callback exceptions to EnumWindows.
            # Preserve the failure explicitly instead of returning partial data.
            callback_errors.append(error)
            return False

    callback_ref = api.EnumWindowsProc(callback)
    completed = api.EnumWindows(callback_ref, 0)
    if callback_errors:
        raise callback_errors[0]
    if not completed:
        raise OSError("EnumWindows failed")
    return windows


def _find_window_by_title(title: str, substring: bool = True) -> dict:
    """Find a window by title match."""
    windows = _get_all_windows()

    if substring:
        matches = [w for w in windows if title.lower() in w["title"].lower()]
    else:
        matches = [w for w in windows if w["title"].lower() == title.lower()]

    return matches[0] if matches else None


def list_windows():
    """
    List all visible windows on the desktop.

    Returns:
        JSON with window list
    """
    try:
        windows = _get_all_windows()
        return {
            "count": len(windows),
            "windows": windows,
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Window enumeration failed: {str(e)}")


def focus_window(title: str = None, substring: bool = True):
    """
    Focus a window by title.

    Args:
        title: Window title to focus (None = just return available windows)
        substring: If True, match title as substring

    Returns:
        JSON with focus result
    """
    api = _require_native()
    try:
        if not title:
            return {
                "status": "no_title",
                "available_windows": [w["title"] for w in _get_all_windows()[:20]],
            }
        win = _find_window_by_title(title, substring)
        if not win:
            return {
                "status": "not_found",
                "title_searched": title,
                "substring": substring,
                "available_windows": [w["title"] for w in _get_all_windows()[:20]],
            }

        hwnd = int(win["handle"], 16)

        # Restore window if minimized
        api.ShowWindow(hwnd, SW_RESTORE)
        api.ShowWindow(hwnd, SW_SHOW)

        # Bring to foreground
        api.SetForegroundWindow(hwnd)

        # Verify
        foreground = api.GetForegroundWindow()
        focused = foreground == hwnd

        return {
            "status": "focused" if focused else "focus_attempted",
            "handle": win["handle"],
            "title": win["title"],
            "focused": focused,
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Window focus failed: {str(e)}")


def inspect_window(title: str = None, handle: str = None):
    """
    Inspect a window by title or handle — detailed properties.

    Returns window class name, process ID, thread ID, rect, visibility, and z-order.
    Compatible with WineBot's POST /inspect/window.
    """
    api = _require_native()
    try:
        if handle:
            hwnd = int(handle, 16)
            win_info = None
            # Verify this window still exists with the given title if both provided
            windows = _get_all_windows()
            for w in windows:
                if w["handle"] == hex(hwnd):
                    win_info = w
                    break
            if not win_info:
                return {"status": "not_found", "handle": handle}
        elif title:
            win_info = _find_window_by_title(title, substring=True)
            if not win_info:
                return {"status": "not_found", "title_searched": title}
            hwnd = int(win_info["handle"], 16)
        else:
            return {"status": "no_query", "available_windows": [w["title"] for w in _get_all_windows()[:20]]}

        # Get class name
        class_buf = ctypes.create_unicode_buffer(256)
        api.GetClassNameW(hwnd, class_buf, 256)

        # Get process/thread
        process_id = wintypes.DWORD()
        thread_id = api.GetWindowThreadProcessId(hwnd, ctypes.byref(process_id))

        # Check if foreground
        foreground_hwnd = api.GetForegroundWindow()
        is_foreground = (hwnd == foreground_hwnd)

        # Get window text (full, uncapped)
        full_length = api.GetWindowTextLengthW(hwnd)
        if full_length > 0:
            full_buf = ctypes.create_unicode_buffer(full_length + 1)
            api.GetWindowTextW(hwnd, full_buf, full_length + 1)
            full_title = full_buf.value
        else:
            full_title = win_info.get("title", "") if win_info else ""

        return {
            "status": "found",
            "handle": hex(hwnd),
            "title": full_title,
            "class_name": class_buf.value,
            "thread_id": thread_id,
            "process_id": process_id.value,
            "is_foreground": is_foreground,
            "visible": win_info.get("visible", True) if win_info else False,
            "rect": win_info.get("rect", {}) if win_info else {},
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Window inspection failed: {str(e)}")
