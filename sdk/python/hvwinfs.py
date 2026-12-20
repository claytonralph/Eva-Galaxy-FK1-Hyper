"""Strict Windows NTFS staging adapter. Trusted local parent namespace required.
Never falls back to file-only flushing. No ordinary-user durability claim.
"""
import ctypes as c
from ctypes import wintypes as w
import msvcrt
import os
from pathlib import Path
from contextlib import contextmanager

k = c.WinDLL('kernel32', use_last_error=True)
a = c.WinDLL('advapi32', use_last_error=True)
P = c.c_void_p
D = w.DWORD
H = w.HANDLE
BAD = P(-1).value
READ, WRITE, READ_CONTROL = 0x80000000, 0x40000000, 0x20000
REPARSE, DIRECTORY = 0x400, 0x10
OPEN_EXISTING, CREATE_NEW, OPEN_ALWAYS = 3, 1, 4


def api(dll, name, result, *args):
    f = getattr(dll, name)
    f.restype = result
    f.argtypes = args
    return f


class SecurityAttributes(c.Structure):
    _fields_ = [('length', D), ('descriptor', P), ('inherit', w.BOOL)]


class Info(c.Structure):
    _fields_ = [('attributes', D), ('creation', w.FILETIME), ('access', w.FILETIME),
                ('write', w.FILETIME), ('volume', D), ('size_hi', D), ('size_lo', D),
                ('links', D), ('index_hi', D), ('index_lo', D)]


create = api(k, 'CreateFileW', H, w.LPCWSTR, D, D, P, D, D, H)
close = api(k, 'CloseHandle', w.BOOL, H)
flush = api(k, 'FlushFileBuffers', w.BOOL, H)
info = api(k, 'GetFileInformationByHandle', w.BOOL, H, c.POINTER(Info))
filetype = api(k, 'GetFileType', D, H)
attributes = api(k, 'GetFileAttributesW', D, w.LPCWSTR)
drive_type = api(k, 'GetDriveTypeW', w.UINT, w.LPCWSTR)
volume_info = api(k, 'GetVolumeInformationW', w.BOOL, w.LPCWSTR, w.LPWSTR, D, P, P, P, w.LPWSTR, D)
volume_path = api(k, 'GetVolumePathNameW', w.BOOL, w.LPCWSTR, w.LPWSTR, D)
mkdir_api = api(k, 'CreateDirectoryW', w.BOOL, w.LPCWSTR, P)
local_free = api(k, 'LocalFree', P, P)
process = api(k, 'GetCurrentProcess', H)
open_token = api(a, 'OpenProcessToken', w.BOOL, H, D, c.POINTER(H))
token_info = api(a, 'GetTokenInformation', w.BOOL, H, D, P, D, c.POINTER(D))
sid_string = api(a, 'ConvertSidToStringSidW', w.BOOL, P, c.POINTER(P))
convert_sd = api(a, 'ConvertStringSecurityDescriptorToSecurityDescriptorW', w.BOOL, w.LPCWSTR, D, c.POINTER(P), P)
get_security = api(a, 'GetSecurityInfo', D, H, D, D, c.POINTER(P), P, c.POINTER(P), P, c.POINTER(P))
get_control = api(a, 'GetSecurityDescriptorControl', w.BOOL, P, c.POINTER(w.WORD), c.POINTER(D))
get_ace = api(a, 'GetAce', w.BOOL, P, D, c.POINTER(P))


def checked(ok):
    if not ok:
        raise c.WinError(c.get_last_error())


def sid_text(sid):
    if not sid:
        raise ValueError('missing Windows SID')
    out = P()
    checked(sid_string(sid, c.byref(out)))
    try:
        return c.wstring_at(out)
    finally:
        local_free(out)


_managed_barrier = None

def configure_managed_barrier(helper):
    # Bound once at desktop startup, from the bundled application directory.
    # No connection profile or environment variable may select the helper.
    global _managed_barrier
    if _managed_barrier is not None:
        raise RuntimeError('managed durability helper already configured')
    from hvstagebarrier import BrokerBarrier
    _managed_barrier = BrokerBarrier(helper)

def require_enabled():
    if _managed_barrier is not None:
        return
    if os.environ.get("HV_WINDOWS_STAGING_CANDIDATE") != "1":
        raise OSError("Windows encrypted staging candidate is not enabled")


def user_sid():
    token = H()
    checked(open_token(process(), 8, c.byref(token)))
    try:
        n = D()
        token_info(token, 1, None, 0, c.byref(n))
        if not 0 < n.value <= 65536:
            raise ValueError('invalid token size')
        buf = c.create_string_buffer(n.value)
        checked(token_info(token, 1, buf, n, c.byref(n)))
        return sid_text(c.cast(buf, c.POINTER(P))[0])
    finally:
        close(token)


@contextmanager
def private_sd():
    sid = user_sid()
    sd = P()
    checked(convert_sd(f'O:{sid}D:P(A;;FA;;;{sid})', 1, c.byref(sd), None))
    sa = SecurityAttributes(c.sizeof(SecurityAttributes), sd, False)
    try:
        yield c.byref(sa)
    finally:
        local_free(sd)


def safe_path(path, missing=False):
    p = Path(os.path.abspath(path))
    if len(p.drive) != 2 or p.drive[1] != ':' or ':' in str(p)[2:]:
        raise ValueError('local drive path required')
    root = p.anchor
    if drive_type(root) != 3:
        raise ValueError('fixed local drive required')
    fs = c.create_unicode_buffer(32)
    checked(volume_info(root, None, 0, None, None, None, fs, len(fs)))
    if fs.value != 'NTFS':
        raise ValueError('NTFS required')
    cur = Path(root)
    for i, part in enumerate(p.parts[1:], 1):
        if part.endswith(('.', ' ')) or Path(part).is_reserved():
            raise ValueError('ambiguous Windows path')
        cur /= part
        attr = attributes(str(cur))
        if attr == 0xffffffff:
            err = c.get_last_error()
            if missing and i == len(p.parts)-1 and err == 2:
                break
            raise c.WinError(err)
        if attr & REPARSE or (i < len(p.parts)-1 and not attr & DIRECTORY):
            raise ValueError('reparse point or non-directory ancestor refused')
    actual = c.create_unicode_buffer(1024)
    checked(volume_path(str(p.parent if missing else p), actual, len(actual)))
    if actual.value.casefold() != root.casefold():
        raise ValueError('mounted volume refused')
    return p


def validate(h, directory=False):
    st = Info()
    checked(info(h, c.byref(st)))
    if st.attributes & REPARSE or bool(st.attributes & DIRECTORY) != directory:
        raise ValueError('unsafe Windows staging object')
    if not directory and (st.links != 1 or filetype(h) != 1):
        raise ValueError('not a single-link disk file')
    owner, dacl, sd = P(), P(), P()
    rc = get_security(h, 1, 5, c.byref(owner), None, c.byref(dacl), None, c.byref(sd))
    if rc:
        raise c.WinError(rc)
    try:
        sid = user_sid()
        if not sd or not dacl or sid_text(owner) != sid:
            raise ValueError('foreign owner or missing DACL')
        control, revision = w.WORD(), D()
        checked(get_control(sd, c.byref(control), c.byref(revision)))
        if control.value & 0x1004 != 0x1004 or w.WORD.from_address(dacl.value + 4).value != 1:
            raise ValueError('unprotected or nonexclusive DACL')
        ace = P()
        checked(get_ace(dacl, 0, c.byref(ace)))
        if (c.c_ubyte.from_address(ace.value).value != 0 or
                c.c_ubyte.from_address(ace.value+1).value != 0 or
                w.WORD.from_address(ace.value+2).value < 20 or
                D.from_address(ace.value+4).value != 0x1f01ff or
                sid_text(ace.value+8) != sid):
            raise ValueError('unexpected access ACE')
    finally:
        if sd:
            local_free(sd)


def opened(path, access, disposition, directory=False, creating=False):
    p = safe_path(path, creating)
    flags = 0x00200000 | (0x02000000 if directory else 0)
    # No competing handle can open a private file while held, including locks.
    with private_sd() as sa:
        h = create(str(p), access | READ_CONTROL, 0, sa if creating else None, disposition, flags, None)
        err = c.get_last_error()
    if h == BAD:
        raise c.WinError(err)
    try:
        validate(h, directory)
        return h
    except BaseException:
        close(h)
        raise


def private_open(path, flags, mode=0o600):
    require_enabled()
    write = bool(flags & (os.O_WRONLY | os.O_RDWR))
    access = READ | (WRITE if write else 0)
    creating = bool(flags & os.O_CREAT)
    disposition = CREATE_NEW if flags & os.O_EXCL else OPEN_ALWAYS if creating else OPEN_EXISTING
    h = opened(path, access, disposition, creating=creating)
    try:
        return msvcrt.open_osfhandle(h, (flags & (os.O_WRONLY | os.O_RDWR)) | os.O_BINARY)
    except BaseException:
        close(h)
        raise


def private_directory(path):
    h = opened(path, READ, OPEN_EXISTING, directory=True)
    checked(close(h))


def syncdir(path):
    p = safe_path(path)
    require_enabled()
    attr = attributes(str(p))
    if attr == 0xffffffff:
        raise c.WinError(c.get_last_error())
    if not attr & DIRECTORY:
        raise ValueError('directory barrier requires directory')
    if _managed_barrier is not None:
        _managed_barrier(p)
        return
    h = create('\\\\.\\' + p.drive, WRITE, 3, None, OPEN_EXISTING, 0, None)
    if h == BAD:
        raise c.WinError(c.get_last_error())
    try:
        checked(flush(h))
    finally:
        checked(close(h))


def make_stage(path):
    p = safe_path(path, True)
    # Preflight before creating any persistent object.
    syncdir(p.parent)
    with private_sd() as sa:
        if not mkdir_api(str(p), sa):
            err = c.get_last_error()
            if err != 183:
                raise c.WinError(err)
    private_directory(p)
    syncdir(p.parent)


def source_open(path):
    # Sender data need not have a private DACL, but must be a local regular file.
    require_enabled()
    p = safe_path(path)
    h = create(str(p), READ, 1, None, OPEN_EXISTING, 0x00200000, None)
    if h == BAD:
        raise c.WinError(c.get_last_error())
    try:
        st = Info()
        checked(info(h, c.byref(st)))
        if st.attributes & (REPARSE | DIRECTORY) or filetype(h) != 1:
            raise ValueError('unsafe source file')
        return msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        close(h)
        raise
