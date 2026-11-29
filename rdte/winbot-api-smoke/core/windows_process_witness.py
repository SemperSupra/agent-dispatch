"""Read-only Windows *process-local* desktop witness for WinBot #110.

This is a sensor, NOT an authenticated human approval or remote-control issuer.
It reads the CALLER PROCESS's token and WTS connection state. It cannot
attest some other user's desktop and must never run as an HTTP request proxy.
A LocalSystem/Session-0 API service deliberately fails closed.

Native evidence: ProcessIdToSessionId, GetTokenInformation(TokenStatistics,
AuthenticationId), WTSQuerySessionInformationW(WTSConnectState). Logon LUIDs
are unique within an OS boot, not stable credentials or a cryptographic proof.
The process-local control epoch must be reset after every service restart.
"""
from __future__ import annotations

import sys
from dataclasses import dataclass


class NoInteractiveDesktop(RuntimeError):
    pass


@dataclass(frozen=True)
class LocalSessionObservation:
    session_id: int
    logon_luid_high: int
    logon_luid_low: int
    wts_state: int

    def identity(self) -> tuple[str, str]:
        """Two strings suitable for a *reference* epoch core, not user auth."""
        if (type(self.session_id) is not int or type(self.wts_state) is not int
                or type(self.logon_luid_high) is not int
                or type(self.logon_luid_low) is not int):
            raise NoInteractiveDesktop("untyped Windows session identity")
        if not (0 <= self.logon_luid_low <= 0xFFFFFFFF):
            raise NoInteractiveDesktop("invalid logon LUID low part")
        if not (-0x80000000 <= self.logon_luid_high <= 0xFFFFFFFF):
            raise NoInteractiveDesktop("invalid logon LUID high part")
        if self.session_id <= 0 or self.session_id == 0xFFFFFFFF:
            raise NoInteractiveDesktop("service, system or invalid session")
        if self.wts_state != 0:  # WTSActive, not connected/disconnected/idle
            raise NoInteractiveDesktop("Windows session not actively connected")
        if self.logon_luid_high == 0 and self.logon_luid_low == 0:
            raise NoInteractiveDesktop("missing logon AuthenticationId")
        high = self.logon_luid_high & 0xFFFFFFFF
        low = self.logon_luid_low & 0xFFFFFFFF
        return f"win32:session-{self.session_id}", f"logon-luid:{high:08x}{low:08x}"


def _require_default_input_desktop(name: str) -> None:
    """Deny secure UAC/Winlogon/screensaver or unreadable input desktop names."""
    if type(name) is not str or name != "Default":
        raise NoInteractiveDesktop("user input desktop is not Default")


def _read_own_input_desktop() -> str:
    """Read only: OS-owned input desktop name; no desktop switching."""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.OpenInputDesktop.argtypes = (
        wintypes.DWORD, wintypes.BOOL, wintypes.DWORD,
    )
    user32.OpenInputDesktop.restype = wintypes.HANDLE
    user32.GetUserObjectInformationW.argtypes = (
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    )
    user32.GetUserObjectInformationW.restype = wintypes.BOOL
    user32.CloseDesktop.argtypes = (wintypes.HANDLE,)
    user32.CloseDesktop.restype = wintypes.BOOL

    # DESKTOP_READOBJECTS: read-only access, no SwitchDesktop privilege.
    handle = user32.OpenInputDesktop(0, False, 0x0001)
    if not handle:
        raise NoInteractiveDesktop("input desktop cannot be inspected")
    try:
        name = ctypes.create_unicode_buffer(128)
        needed = wintypes.DWORD()
        if not user32.GetUserObjectInformationW(
            handle, 2, ctypes.byref(name), ctypes.sizeof(name),
            ctypes.byref(needed),
        ):
            raise NoInteractiveDesktop("input desktop name inaccessible")
        _require_default_input_desktop(name.value)
        return name.value
    finally:
        user32.CloseDesktop(handle)


def read_own_interactive_session() -> LocalSessionObservation:
    """Use OS calls for the *current* process; never accepts a caller session ID.

    It rejects Session 0 and all *non-active* WTS connection states.
    WARNING: A locked Windows session may still report WTSActive; this
    sensor does not detect lock/secure-desktop state. A protected issuer must
    independently observe the input desktop and verify local consent,
    executable provenance, process token and IPC peer before any grant.
    """
    if sys.platform != "win32":
        raise NoInteractiveDesktop("Windows API unavailable")

    import ctypes
    from ctypes import wintypes

    class LUID(ctypes.Structure):
        _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

    class TokenStatistics(ctypes.Structure):
        _fields_ = [
            ("TokenId", LUID),
            ("AuthenticationId", LUID),
            ("ExpirationTime", ctypes.c_int64),
            ("TokenType", wintypes.DWORD),
            ("ImpersonationLevel", wintypes.DWORD),
            ("DynamicCharged", wintypes.DWORD),
            ("DynamicAvailable", wintypes.DWORD),
            ("GroupCount", wintypes.DWORD),
            ("PrivilegeCount", wintypes.DWORD),
            ("ModifiedId", LUID),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    wts = ctypes.WinDLL("wtsapi32", use_last_error=True)

    kernel.GetCurrentProcessId.restype = wintypes.DWORD
    kernel.ProcessIdToSessionId.argtypes = (wintypes.DWORD, ctypes.POINTER(wintypes.DWORD))
    kernel.ProcessIdToSessionId.restype = wintypes.BOOL
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    advapi.OpenProcessToken.argtypes = (wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE))
    advapi.OpenProcessToken.restype = wintypes.BOOL
    advapi.GetTokenInformation.argtypes = (
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    )
    advapi.GetTokenInformation.restype = wintypes.BOOL
    wts.WTSQuerySessionInformationW.argtypes = (
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_int,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD),
    )
    wts.WTSQuerySessionInformationW.restype = wintypes.BOOL
    wts.WTSFreeMemory.argtypes = (ctypes.c_void_p,)
    wts.WTSFreeMemory.restype = None

    sid = wintypes.DWORD()
    if not kernel.ProcessIdToSessionId(kernel.GetCurrentProcessId(), ctypes.byref(sid)):
        raise NoInteractiveDesktop("unable to query own process session")
    if sid.value in (0, 0xFFFFFFFF):
        raise NoInteractiveDesktop("not an interactive user process")

    token = wintypes.HANDLE()
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        raise NoInteractiveDesktop("cannot inspect own access token")
    try:
        stats = TokenStatistics()
        length = wintypes.DWORD()
        if not advapi.GetTokenInformation(
            token, 10, ctypes.byref(stats), ctypes.sizeof(stats), ctypes.byref(length)
        ):
            raise NoInteractiveDesktop("cannot inspect token statistics")
    finally:
        kernel.CloseHandle(token)

    allocated = ctypes.c_void_p()
    size = wintypes.DWORD()
    # 8 = WTSConnectState. A local-server handle is NULL.
    if not wts.WTSQuerySessionInformationW(
        None, sid, 8, ctypes.byref(allocated), ctypes.byref(size)
    ):
        raise NoInteractiveDesktop("WTS session state unavailable")
    try:
        if size.value != ctypes.sizeof(wintypes.DWORD) or not allocated.value:
            raise NoInteractiveDesktop("malformed WTS connection state")
        state = ctypes.cast(allocated, ctypes.POINTER(wintypes.DWORD)).contents.value
    finally:
        if allocated.value:
            wts.WTSFreeMemory(allocated)

    observation = LocalSessionObservation(
        session_id=sid.value,
        logon_luid_high=stats.AuthenticationId.HighPart,
        logon_luid_low=stats.AuthenticationId.LowPart,
        wts_state=state,
    )
    observation.identity()  # Fail closed on inactive/invalid session.
    _read_own_input_desktop()  # Reject Winlogon, UAC, screensaver desktops.
    return observation
