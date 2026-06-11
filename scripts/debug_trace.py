import ctypes
import codecs
import sys
import threading
import time
from ctypes import wintypes
from pathlib import Path


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)

DEBUG_ONLY_THIS_PROCESS = 0x00000002
CREATE_NO_WINDOW = 0x08000000
STARTF_USESTDHANDLES = 0x00000100
HANDLE_FLAG_INHERIT = 0x00000001
INFINITE = 0xFFFFFFFF
WAIT_TIMEOUT = 0x00000102
MEM_COMMIT = 0x00001000
MEM_RESERVE = 0x00002000
PAGE_READWRITE = 0x04
PAGE_EXECUTE_READWRITE = 0x40
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x00000080
STD_INPUT_HANDLE = -10
DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001
EXCEPTION_BREAKPOINT = 0x80000003
EXCEPTION_SINGLE_STEP = 0x80000004
EXCEPTION_ILLEGAL_INSTRUCTION = 0xC000001D
EXCEPTION_PRIV_INSTRUCTION = 0xC0000096

HW_KIND_EXEC = "exec"
HW_KIND_WRITE = "write"
HW_KIND_RW = "rw"
HW_RW_BITS = {HW_KIND_EXEC: 0b00, HW_KIND_WRITE: 0b01, HW_KIND_RW: 0b11}
HW_LEN_BITS = {1: 0b00, 2: 0b01, 4: 0b11, 8: 0b10}

CONTEXT_AMD64 = 0x00100000
CONTEXT_CONTROL = 0x00000001
CONTEXT_INTEGER = 0x00000002
CONTEXT_SEGMENTS = 0x00000004
CONTEXT_DEBUG_REGISTERS = 0x00000010
CONTEXT_FULL = CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_DEBUG_REGISTERS

THREAD_GET_CONTEXT = 0x0008
THREAD_SET_CONTEXT = 0x0010
THREAD_QUERY_INFORMATION = 0x0040
KEYEVENTF_KEYUP = 0x0002
VK_SHIFT = 0x10
VK_RETURN = 0x0D
KEY_EVENT = 0x0001
SHIFT_PRESSED = 0x0010


class STARTUPINFO(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


class EXCEPTION_RECORD(ctypes.Structure):
    pass


EXCEPTION_RECORD._fields_ = [
    ("ExceptionCode", wintypes.DWORD),
    ("ExceptionFlags", wintypes.DWORD),
    ("ExceptionRecord", ctypes.POINTER(EXCEPTION_RECORD)),
    ("ExceptionAddress", ctypes.c_void_p),
    ("NumberParameters", wintypes.DWORD),
    ("ExceptionInformation", ctypes.c_ulonglong * 15),
]


class EXCEPTION_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("ExceptionRecord", EXCEPTION_RECORD),
        ("dwFirstChance", wintypes.DWORD),
    ]


class CREATE_THREAD_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("hThread", wintypes.HANDLE),
        ("lpThreadLocalBase", ctypes.c_void_p),
        ("lpStartAddress", ctypes.c_void_p),
    ]


class CREATE_PROCESS_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("hFile", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("lpBaseOfImage", ctypes.c_void_p),
        ("dwDebugInfoFileOffset", wintypes.DWORD),
        ("nDebugInfoSize", wintypes.DWORD),
        ("lpThreadLocalBase", ctypes.c_void_p),
        ("lpStartAddress", ctypes.c_void_p),
        ("lpImageName", ctypes.c_void_p),
        ("fUnicode", wintypes.WORD),
    ]


class EXIT_THREAD_DEBUG_INFO(ctypes.Structure):
    _fields_ = [("dwExitCode", wintypes.DWORD)]


class EXIT_PROCESS_DEBUG_INFO(ctypes.Structure):
    _fields_ = [("dwExitCode", wintypes.DWORD)]


class LOAD_DLL_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("hFile", wintypes.HANDLE),
        ("lpBaseOfDll", ctypes.c_void_p),
        ("dwDebugInfoFileOffset", wintypes.DWORD),
        ("nDebugInfoSize", wintypes.DWORD),
        ("lpImageName", ctypes.c_void_p),
        ("fUnicode", wintypes.WORD),
    ]


class UNLOAD_DLL_DEBUG_INFO(ctypes.Structure):
    _fields_ = [("lpBaseOfDll", ctypes.c_void_p)]


class OUTPUT_DEBUG_STRING_INFO(ctypes.Structure):
    _fields_ = [
        ("lpDebugStringData", ctypes.c_void_p),
        ("fUnicode", wintypes.WORD),
        ("nDebugStringLength", wintypes.WORD),
    ]


class RIP_INFO(ctypes.Structure):
    _fields_ = [
        ("dwError", wintypes.DWORD),
        ("dwType", wintypes.DWORD),
    ]


class DEBUG_EVENT_UNION(ctypes.Union):
    _fields_ = [
        ("Exception", EXCEPTION_DEBUG_INFO),
        ("CreateThread", CREATE_THREAD_DEBUG_INFO),
        ("CreateProcessInfo", CREATE_PROCESS_DEBUG_INFO),
        ("ExitThread", EXIT_THREAD_DEBUG_INFO),
        ("ExitProcess", EXIT_PROCESS_DEBUG_INFO),
        ("LoadDll", LOAD_DLL_DEBUG_INFO),
        ("UnloadDll", UNLOAD_DLL_DEBUG_INFO),
        ("DebugString", OUTPUT_DEBUG_STRING_INFO),
        ("RipInfo", RIP_INFO),
    ]


class DEBUG_EVENT(ctypes.Structure):
    _fields_ = [
        ("dwDebugEventCode", wintypes.DWORD),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
        ("u", DEBUG_EVENT_UNION),
    ]


class CONTEXT(ctypes.Structure):
    _fields_ = [
        ("P1Home", ctypes.c_ulonglong),
        ("P2Home", ctypes.c_ulonglong),
        ("P3Home", ctypes.c_ulonglong),
        ("P4Home", ctypes.c_ulonglong),
        ("P5Home", ctypes.c_ulonglong),
        ("P6Home", ctypes.c_ulonglong),
        ("ContextFlags", wintypes.DWORD),
        ("MxCsr", wintypes.DWORD),
        ("SegCs", wintypes.WORD),
        ("SegDs", wintypes.WORD),
        ("SegEs", wintypes.WORD),
        ("SegFs", wintypes.WORD),
        ("SegGs", wintypes.WORD),
        ("SegSs", wintypes.WORD),
        ("EFlags", wintypes.DWORD),
        ("Dr0", ctypes.c_ulonglong),
        ("Dr1", ctypes.c_ulonglong),
        ("Dr2", ctypes.c_ulonglong),
        ("Dr3", ctypes.c_ulonglong),
        ("Dr6", ctypes.c_ulonglong),
        ("Dr7", ctypes.c_ulonglong),
        ("Rax", ctypes.c_ulonglong),
        ("Rcx", ctypes.c_ulonglong),
        ("Rdx", ctypes.c_ulonglong),
        ("Rbx", ctypes.c_ulonglong),
        ("Rsp", ctypes.c_ulonglong),
        ("Rbp", ctypes.c_ulonglong),
        ("Rsi", ctypes.c_ulonglong),
        ("Rdi", ctypes.c_ulonglong),
        ("R8", ctypes.c_ulonglong),
        ("R9", ctypes.c_ulonglong),
        ("R10", ctypes.c_ulonglong),
        ("R11", ctypes.c_ulonglong),
        ("R12", ctypes.c_ulonglong),
        ("R13", ctypes.c_ulonglong),
        ("R14", ctypes.c_ulonglong),
        ("R15", ctypes.c_ulonglong),
        ("Rip", ctypes.c_ulonglong),
        ("Tail", ctypes.c_ubyte * 0x3D0),
    ]


class KEY_EVENT_RECORD(ctypes.Structure):
    _fields_ = [
        ("bKeyDown", wintypes.BOOL),
        ("wRepeatCount", wintypes.WORD),
        ("wVirtualKeyCode", wintypes.WORD),
        ("wVirtualScanCode", wintypes.WORD),
        ("UnicodeChar", wintypes.WCHAR),
        ("dwControlKeyState", wintypes.DWORD),
    ]


class INPUT_RECORD_EVENT(ctypes.Union):
    _fields_ = [
        ("KeyEvent", KEY_EVENT_RECORD),
        ("Padding", ctypes.c_ubyte * 16),
    ]


class INPUT_RECORD(ctypes.Structure):
    _fields_ = [
        ("EventType", wintypes.WORD),
        ("Event", INPUT_RECORD_EVENT),
    ]


kernel32.CreateProcessW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.LPWSTR,
    ctypes.c_void_p,
    ctypes.c_void_p,
    wintypes.BOOL,
    wintypes.DWORD,
    ctypes.c_void_p,
    wintypes.LPCWSTR,
    ctypes.POINTER(STARTUPINFO),
    ctypes.POINTER(PROCESS_INFORMATION),
]
kernel32.CreateProcessW.restype = wintypes.BOOL
kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
    ctypes.c_void_p,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.HANDLE,
]
kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.GetStdHandle.argtypes = [wintypes.DWORD]
kernel32.GetStdHandle.restype = wintypes.HANDLE
kernel32.AttachConsole.argtypes = [wintypes.DWORD]
kernel32.AttachConsole.restype = wintypes.BOOL
kernel32.FreeConsole.argtypes = []
kernel32.FreeConsole.restype = wintypes.BOOL
kernel32.WriteConsoleInputW.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(INPUT_RECORD),
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
kernel32.WriteConsoleInputW.restype = wintypes.BOOL
kernel32.WaitForDebugEvent.argtypes = [ctypes.POINTER(DEBUG_EVENT), wintypes.DWORD]
kernel32.WaitForDebugEvent.restype = wintypes.BOOL
kernel32.ContinueDebugEvent.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.DWORD]
kernel32.ContinueDebugEvent.restype = wintypes.BOOL
kernel32.DebugActiveProcessStop.argtypes = [wintypes.DWORD]
kernel32.DebugActiveProcessStop.restype = wintypes.BOOL
kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.WaitForSingleObject.restype = wintypes.DWORD
kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel32.GetExitCodeProcess.restype = wintypes.BOOL
kernel32.ReadProcessMemory.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
kernel32.ReadProcessMemory.restype = wintypes.BOOL
kernel32.WriteProcessMemory.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
kernel32.WriteProcessMemory.restype = wintypes.BOOL
kernel32.FlushInstructionCache.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t]
kernel32.FlushInstructionCache.restype = wintypes.BOOL
kernel32.VirtualProtectEx.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_size_t,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
kernel32.VirtualProtectEx.restype = wintypes.BOOL
kernel32.VirtualAllocEx.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_size_t,
    wintypes.DWORD,
    wintypes.DWORD,
]
kernel32.VirtualAllocEx.restype = ctypes.c_void_p
kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenThread.restype = wintypes.HANDLE
kernel32.GetThreadContext.argtypes = [wintypes.HANDLE, ctypes.POINTER(CONTEXT)]
kernel32.GetThreadContext.restype = wintypes.BOOL
kernel32.SetThreadContext.argtypes = [wintypes.HANDLE, ctypes.POINTER(CONTEXT)]
kernel32.SetThreadContext.restype = wintypes.BOOL
kernel32.CreatePipe.argtypes = [
    ctypes.POINTER(wintypes.HANDLE),
    ctypes.POINTER(wintypes.HANDLE),
    ctypes.POINTER(SECURITY_ATTRIBUTES),
    wintypes.DWORD,
]
kernel32.CreatePipe.restype = wintypes.BOOL
kernel32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
kernel32.SetHandleInformation.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
user32.VkKeyScanW.argtypes = [wintypes.WCHAR]
user32.VkKeyScanW.restype = ctypes.c_short
user32.MapVirtualKeyW.argtypes = [wintypes.UINT, wintypes.UINT]
user32.MapVirtualKeyW.restype = wintypes.UINT
user32.keybd_event.argtypes = [wintypes.BYTE, wintypes.BYTE, wintypes.DWORD, ctypes.c_ulonglong]
user32.keybd_event.restype = None
kernel32.ReadFile.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
    ctypes.c_void_p,
]
kernel32.ReadFile.restype = wintypes.BOOL
kernel32.WriteFile.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
    ctypes.c_void_p,
]
kernel32.WriteFile.restype = wintypes.BOOL


def check(ok, what):
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error(), what)


def read_byte(hprocess, addr):
    buf = ctypes.c_ubyte()
    done = ctypes.c_size_t()
    check(kernel32.ReadProcessMemory(hprocess, ctypes.c_void_p(addr), ctypes.byref(buf), 1, ctypes.byref(done)), "ReadProcessMemory")
    return buf.value


def read_bytes(hprocess, addr, size):
    if not addr or size <= 0:
        return None
    buf = (ctypes.c_ubyte * size)()
    done = ctypes.c_size_t()
    ok = kernel32.ReadProcessMemory(hprocess, ctypes.c_void_p(addr), ctypes.byref(buf), size, ctypes.byref(done))
    if not ok or done.value == 0:
        return None
    return bytes(buf[: done.value])


def read_u64(hprocess, addr):
    data = read_bytes(hprocess, addr, 8)
    if data is None or len(data) != 8:
        return None
    return int.from_bytes(data, "little")


def read_u32(hprocess, addr):
    data = read_bytes(hprocess, addr, 4)
    if data is None or len(data) != 4:
        return None
    return int.from_bytes(data, "little")


def write_byte(hprocess, addr, value):
    buf = ctypes.c_ubyte(value)
    done = ctypes.c_size_t()
    check(kernel32.WriteProcessMemory(hprocess, ctypes.c_void_p(addr), ctypes.byref(buf), 1, ctypes.byref(done)), "WriteProcessMemory")
    kernel32.FlushInstructionCache(hprocess, ctypes.c_void_p(addr), 1)


def write_bytes(hprocess, addr, data):
    if not addr or not data:
        return
    buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    done = ctypes.c_size_t()
    check(kernel32.WriteProcessMemory(hprocess, ctypes.c_void_p(addr), ctypes.byref(buf), len(data), ctypes.byref(done)), "WriteProcessMemory")
    kernel32.FlushInstructionCache(hprocess, ctypes.c_void_p(addr), len(data))


def remote_alloc(hprocess, size, protect=PAGE_READWRITE):
    addr = kernel32.VirtualAllocEx(
        hprocess,
        None,
        size,
        MEM_COMMIT | MEM_RESERVE,
        protect,
    )
    if not addr:
        raise ctypes.WinError(ctypes.get_last_error(), "VirtualAllocEx")
    return int(addr)


def get_context(thread_id):
    hthread = kernel32.OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION, False, thread_id)
    check(hthread, "OpenThread")
    ctx = CONTEXT()
    ctx.ContextFlags = CONTEXT_FULL
    check(kernel32.GetThreadContext(hthread, ctypes.byref(ctx)), "GetThreadContext")
    return hthread, ctx


def set_context(hthread, ctx):
    check(kernel32.SetThreadContext(hthread, ctypes.byref(ctx)), "SetThreadContext")


def install_hw_breakpoints(log, ctx, image_base, rvas, hw_breakpoints, reason):
    ctx.Dr7 = 0
    hw_breakpoints.clear()
    for slot, spec in enumerate(rvas[:4]):
        if isinstance(spec, tuple):
            rva, kind, size = spec
        else:
            rva, kind, size = spec, HW_KIND_EXEC, 1
        if kind not in HW_RW_BITS:
            log(f"hw_bp unsupported kind={kind!r} rva=0x{rva:x}")
            continue
        if size not in HW_LEN_BITS:
            log(f"hw_bp unsupported size={size} rva=0x{rva:x}")
            continue
        addr = image_base + rva
        setattr(ctx, f"Dr{slot}", addr)
        ctx.Dr7 |= 1 << (slot * 2)
        ctx.Dr7 |= HW_RW_BITS[kind] << (16 + slot * 4)
        ctx.Dr7 |= HW_LEN_BITS[size] << (18 + slot * 4)
        name = f"hw_bp_{rva:x}" if kind == HW_KIND_EXEC else f"hw_watch_{kind}_{size}_{rva:x}"
        match = (slot, name, rva, kind, size, addr)
        hw_breakpoints[addr] = match
        hw_breakpoints[("slot", slot)] = match
        log(
            f"hw_bp reason={reason} slot={slot} kind={kind} size={size} "
            f"rva=0x{rva:x} addr=0x{addr:x}"
        )


def fmt_regs(ctx, image_base):
    names = [
        "Rip",
        "Rax",
        "Rcx",
        "Rdx",
        "Rbx",
        "Rsp",
        "Rbp",
        "Rsi",
        "Rdi",
        "R8",
        "R9",
        "R10",
        "R11",
        "R12",
        "R13",
        "R14",
        "R15",
        "EFlags",
    ]
    parts = []
    for name in names:
        val = getattr(ctx, name)
        suffix = ""
        if image_base <= val < image_base + 0x200000:
            suffix = f"(+0x{val - image_base:x})"
        parts.append(f"{name.lower()}=0x{val:x}{suffix}")
    return " ".join(parts)


REG_NAMES = {
    name.lower(): name
    for name in [
        "Rax",
        "Rcx",
        "Rdx",
        "Rbx",
        "Rsp",
        "Rbp",
        "Rsi",
        "Rdi",
        "R8",
        "R9",
        "R10",
        "R11",
        "R12",
        "R13",
        "R14",
        "R15",
        "Rip",
        "EFlags",
    ]
}


def apply_reg_sets(log, ctx, rva, reg_sets):
    if rva not in reg_sets:
        return False
    for raw_name, value in reg_sets[rva]:
        name = REG_NAMES.get(raw_name.lower())
        if not name:
            log(f"set_reg unknown register {raw_name!r} at rva=0x{rva:x}")
            continue
        old = getattr(ctx, name)
        setattr(ctx, name, value)
        log(f"set_reg rva=0x{rva:x} {name}=0x{value:x} old=0x{old:x}")
    return True


def apply_image_reg_sets(log, ctx, image_base, rva, image_reg_sets):
    if rva not in image_reg_sets:
        return False
    for raw_name, image_rva in image_reg_sets[rva]:
        name = REG_NAMES.get(raw_name.lower())
        if not name:
            log(f"set_image_at unknown register {raw_name!r} at rva=0x{rva:x}")
            continue
        old = getattr(ctx, name)
        value = image_base + image_rva
        setattr(ctx, name, value)
        log(f"set_image_at rva=0x{rva:x} {name}=image+0x{image_rva:x} value=0x{value:x} old=0x{old:x}")
    return True


def apply_mem_writes(log, hprocess, image_base, rva, mem_writes):
    if rva not in mem_writes:
        return False
    for target_rva, data in mem_writes[rva]:
        addr = image_base + target_rva
        old = read_bytes(hprocess, addr, len(data)) or b""
        write_bytes(hprocess, addr, data)
        log(
            f"write_rva_at hit=0x{rva:x} target=0x{target_rva:x} "
            f"old={old.hex()} new={data.hex()}"
        )
    return True


def apply_image_ptr_writes(log, hprocess, image_base, rva, image_ptr_writes):
    if rva not in image_ptr_writes:
        return False
    for target_rva, value_rva in image_ptr_writes[rva]:
        addr = image_base + target_rva
        value = image_base + value_rva
        old = read_bytes(hprocess, addr, 8) or b""
        write_bytes(hprocess, addr, value.to_bytes(8, "little"))
        log(
            f"write_image_ptr_at hit=0x{rva:x} target=0x{target_rva:x} "
            f"value=image+0x{value_rva:x} old={old.hex()} new=0x{value:x}"
        )
    return True


def apply_alloc_lists(log, hprocess, image_base, rva, alloc_list_actions):
    if rva not in alloc_list_actions:
        return False

    for callback_rva in alloc_list_actions[rva]:
        base = remote_alloc(hprocess, 0x1000)
        blob = bytearray(0x60)

        def put_qword(offset, value):
            blob[offset : offset + 8] = value.to_bytes(8, "little")

        put_qword(0x00, base + 0x20)
        put_qword(0x08, 1)
        put_qword(0x20, base + 0x40)
        put_qword(0x28, base + 0x40)
        put_qword(0x40, base + 0x20)
        put_qword(0x48, base + 0x20)
        put_qword(0x50, image_base + callback_rva)
        put_qword(0x58, 0)

        old_head = read_bytes(hprocess, image_base + 0x162BB0, 8) or b""
        old_flag = read_bytes(hprocess, image_base + 0x162C00, 1) or b""
        write_bytes(hprocess, base, bytes(blob))
        write_bytes(hprocess, image_base + 0x162BB0, base.to_bytes(8, "little"))
        write_bytes(hprocess, image_base + 0x162C00, b"\x00")
        log(
            f"alloc_list_at hit=0x{rva:x} base=0x{base:x} callback=image+0x{callback_rva:x} "
            f"old_head={old_head.hex()} old_flag={old_flag.hex()}"
        )

    return True


def encode_state_case0(value):
    return (
        0,
        0,
        u64(value) ^ 0xFFFF0000,
        0,
    )


def build_score_callback_stub(image_base, value):
    # callback(context, event, size): set DAT_162b30 to decoded value, leaving event result untouched.
    score_global = image_base + 0x162B30
    _, case, key, salt = encode_state_case0(value)
    code = bytearray()
    code += b"\x48\xa1" + score_global.to_bytes(8, "little")  # mov rax, [abs DAT_162b30]
    code += b"\x48\x85\xc0"  # test rax, rax
    code += b"\x74\x25"  # je set_result
    code += b"\x48\xc7\x00\x00\x00\x00\x00"  # mov qword [rax], 0
    code += b"\x48\xc7\x40\x08" + case.to_bytes(4, "little")  # mov qword [rax+8], case
    code += b"\x48\xb9" + key.to_bytes(8, "little")  # mov rcx, key
    code += b"\x48\x89\x48\x10"  # mov [rax+0x10], rcx
    code += b"\x48\xc7\x40\x18" + salt.to_bytes(4, "little")  # mov qword [rax+0x18], salt
    code += b"\xc3"
    return bytes(code)


def build_event_result_callback_stub(value):
    # callback(context, event, size): event[0x58] = value.
    code = bytearray()
    code += b"\x48\xc7\x42\x58" + (value & 0xFFFFFFFF).to_bytes(4, "little")
    code += b"\xc3"
    return bytes(code)


def apply_alloc_score_lists(log, hprocess, image_base, rva, alloc_score_list_actions):
    if rva not in alloc_score_list_actions:
        return False

    for value in alloc_score_list_actions[rva]:
        base = remote_alloc(hprocess, 0x1000, PAGE_EXECUTE_READWRITE)
        code_addr = base + 0x80
        blob = bytearray(0x1000)

        def put_qword(offset, qword):
            blob[offset : offset + 8] = qword.to_bytes(8, "little")

        put_qword(0x00, base + 0x20)
        put_qword(0x08, 1)
        put_qword(0x20, base + 0x40)
        put_qword(0x28, base + 0x40)
        put_qword(0x40, base + 0x20)
        put_qword(0x48, base + 0x20)
        put_qword(0x50, code_addr)
        put_qword(0x58, 0)
        stub = build_score_callback_stub(image_base, value)
        blob[0x80 : 0x80 + len(stub)] = stub

        old_head = read_bytes(hprocess, image_base + 0x162BB0, 8) or b""
        old_flag = read_bytes(hprocess, image_base + 0x162C00, 1) or b""
        write_bytes(hprocess, base, bytes(blob))
        write_bytes(hprocess, image_base + 0x162BB0, base.to_bytes(8, "little"))
        write_bytes(hprocess, image_base + 0x162C00, b"\x00")
        log(
            f"alloc_score_list_at hit=0x{rva:x} base=0x{base:x} code=0x{code_addr:x} "
            f"value=0x{value:x} old_head={old_head.hex()} old_flag={old_flag.hex()} stub={stub.hex()}"
        )

    return True


def apply_alloc_event_result_lists(log, hprocess, image_base, rva, alloc_event_result_list_actions):
    if rva not in alloc_event_result_list_actions:
        return False

    for value in alloc_event_result_list_actions[rva]:
        base = remote_alloc(hprocess, 0x1000, PAGE_EXECUTE_READWRITE)
        code_addr = base + 0x80
        blob = bytearray(0x1000)

        def put_qword(offset, qword):
            blob[offset : offset + 8] = qword.to_bytes(8, "little")

        put_qword(0x00, base + 0x20)
        put_qword(0x08, 1)
        put_qword(0x20, base + 0x40)
        put_qword(0x28, base + 0x40)
        put_qword(0x40, base + 0x20)
        put_qword(0x48, base + 0x20)
        put_qword(0x50, code_addr)
        put_qword(0x58, 0)
        stub = build_event_result_callback_stub(value)
        blob[0x80 : 0x80 + len(stub)] = stub

        old_head = read_bytes(hprocess, image_base + 0x162BB0, 8) or b""
        old_flag = read_bytes(hprocess, image_base + 0x162C00, 1) or b""
        write_bytes(hprocess, base, bytes(blob))
        write_bytes(hprocess, image_base + 0x162BB0, base.to_bytes(8, "little"))
        write_bytes(hprocess, image_base + 0x162C00, b"\x00")
        log(
            f"alloc_event_result_list_at hit=0x{rva:x} base=0x{base:x} code=0x{code_addr:x} "
            f"value=0x{value:x} old_head={old_head.hex()} old_flag={old_flag.hex()} stub={stub.hex()}"
        )

    return True


def apply_one_reg_mem_write(log, hprocess, ctx, rva, raw_name, offset, data, prefix="write_reg_at"):
    name = REG_NAMES.get(raw_name.lower())
    if not name:
        log(f"{prefix} unknown register {raw_name!r} at rva=0x{rva:x}")
        return False
    base = getattr(ctx, name)
    addr = (base + offset) & MASK64
    old = read_bytes(hprocess, addr, len(data)) or b""
    write_bytes(hprocess, addr, data)
    log(
        f"{prefix} hit=0x{rva:x} {name}+0x{offset:x}=0x{addr:x} "
        f"old={old.hex()} new={data.hex()}"
    )
    return True


def apply_reg_mem_writes(log, hprocess, ctx, rva, reg_mem_writes, reg_mem_writes_by_hit, reg_mem_write_hit_counts):
    if rva not in reg_mem_writes and rva not in reg_mem_writes_by_hit:
        return False
    hit_count = reg_mem_write_hit_counts.get(rva, 0) + 1
    reg_mem_write_hit_counts[rva] = hit_count
    applied = False
    for raw_name, offset, data in reg_mem_writes.get(rva, []):
        applied = apply_one_reg_mem_write(log, hprocess, ctx, rva, raw_name, offset, data) or applied
    for expected_hit, raw_name, offset, data in reg_mem_writes_by_hit.get(rva, []):
        if hit_count != expected_hit:
            continue
        applied = (
            apply_one_reg_mem_write(
                log,
                hprocess,
                ctx,
                rva,
                raw_name,
                offset,
                data,
                prefix=f"write_reg_at_hit#{hit_count}",
            )
            or applied
        )
    if not applied:
        log(f"write_reg_at rva=0x{rva:x} hit={hit_count} no matching action")
    return True


def apply_mem_logs(log, hprocess, image_base, rva, mem_logs):
    if rva not in mem_logs:
        return False
    for target_rva, size in mem_logs[rva]:
        addr = image_base + target_rva
        log_mem_window(log, hprocess, f"log_rva hit=0x{rva:x} target=0x{target_rva:x}", addr, size)
    return True


def apply_reg_copies(log, ctx, rva, reg_copies):
    if rva not in reg_copies:
        return False
    for raw_dst, raw_src in reg_copies[rva]:
        dst = REG_NAMES.get(raw_dst.lower())
        src = REG_NAMES.get(raw_src.lower())
        if not dst or not src:
            log(f"copy_reg unknown register {raw_dst!r}<-{raw_src!r} at rva=0x{rva:x}")
            continue
        old = getattr(ctx, dst)
        value = getattr(ctx, src)
        setattr(ctx, dst, value)
        log(f"copy_reg rva=0x{rva:x} {dst}={src} value=0x{value:x} old=0x{old:x}")
    return True


def apply_reg_add_sets(log, ctx, rva, reg_add_sets):
    if rva not in reg_add_sets:
        return False
    for raw_dst, raw_base, offset in reg_add_sets[rva]:
        dst = REG_NAMES.get(raw_dst.lower())
        base_reg = REG_NAMES.get(raw_base.lower())
        if not dst or not base_reg:
            log(f"set_reg_add unknown register {raw_dst!r}<-{raw_base!r} at rva=0x{rva:x}")
            continue
        old = getattr(ctx, dst)
        base = getattr(ctx, base_reg)
        value = (base + offset) & MASK64
        setattr(ctx, dst, value)
        log(
            f"set_reg_add rva=0x{rva:x} {dst}={base_reg}+0x{offset:x} "
            f"value=0x{value:x} old=0x{old:x}"
        )
    return True


def read_saved_context_rip(hprocess, ctx):
    ex_ptrs = ctx.Rdi
    if not ex_ptrs:
        return None
    ctxptr = read_u64(hprocess, ex_ptrs + 8)
    if not ctxptr:
        return None
    return read_u64(hprocess, ctxptr + 0xF8)


def fmt_bytes(data):
    if data is None:
        return "<unreadable>"
    hx = data.hex(" ")
    asc = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    return f"hex={hx} ascii={asc!r}"


def dump_vector(log, hprocess, label, addr, dump_prefix=None):
    if not addr:
        log(f"{label}: null")
        return
    begin = read_u64(hprocess, addr)
    end = read_u64(hprocess, addr + 8)
    cap = read_u64(hprocess, addr + 16)
    if begin is None or end is None or cap is None:
        log(f"{label}: unreadable addr=0x{addr:x}")
        return
    length = end - begin if end >= begin else None
    cap_len = cap - begin if cap >= begin else None
    log(f"{label}: obj=0x{addr:x} begin=0x{begin:x} end=0x{end:x} cap=0x{cap:x} len={length} cap_len={cap_len}")
    if length is not None and 0 < length <= 0x400000:
        data = read_bytes(hprocess, begin, min(length, 64))
        log(f"{label}.bytes: {fmt_bytes(data)}")
        if dump_prefix:
            full = read_bytes(hprocess, begin, length)
            if full is not None and len(full) == length:
                dump_dir = Path("trace_dumps")
                dump_dir.mkdir(exist_ok=True)
                out = dump_dir / f"{dump_prefix}_{label}_{begin:x}_{length:x}.bin"
                out.write_bytes(full)
                log(f"{label}.dump: {out}")


def is_user_pointer(value):
    return 0x10000 <= value < 0x0000800000000000


def log_mem_window(log, hprocess, label, addr, size=0x80):
    if not is_user_pointer(addr):
        return
    data = read_bytes(hprocess, addr, size)
    if data is None:
        log(f"{label}@0x{addr:x}: unreadable")
        return
    log(f"{label}@0x{addr:x}: {fmt_bytes(data)}")


def signed64(value):
    value &= 0xFFFFFFFFFFFFFFFF
    return value - (1 << 64) if value & (1 << 63) else value


MASK64 = 0xFFFFFFFFFFFFFFFF
STATE_CASE2_TABLE = (0xA, 0xB, 0xC, 0xD, 0xE, 0xF, 0x1, 0x3)


def u64(value):
    return value & MASK64


def ror64(value, bits):
    value &= MASK64
    bits &= 63
    return ((value >> bits) | (value << (64 - bits))) & MASK64


def fib_mod93(value):
    count = value % 93
    a, b = 0, 1
    for _ in range(count):
        a, b = b, (a + b) & MASK64
    return a


def decode_state_qwords(values):
    if values is None or len(values) < 4:
        return None
    case = values[1] & 0xFFFFFFFF
    key = values[2]
    salt = values[3]
    if case > 9:
        return 0
    if case == 0:
        mix = ((~salt & 0xFFFF0000) | (salt & 0xFFFF)) & MASK64
        return u64(ror64(salt, 5) ^ mix ^ key)
    if case == 1:
        x = salt
        x = u64(x ^ u64(x << 13))
        x = u64(x ^ (x >> 17))
        mixed = u64(((x >> 5) ^ (x & 0x07FFFFFFFFFFF800)) >> 11)
        return u64(mixed ^ key)
    if case == 2:
        mixed = (salt >> 32) ^ STATE_CASE2_TABLE[salt & 7]
        return u64(mixed ^ key)
    if case == 3:
        mixed = u64(u64(salt << 21) | salt)
        mixed = u64(mixed ^ (salt >> 35))
        return u64(key - mixed)
    if case == 4:
        x = u64(salt ^ (salt >> 12))
        mixed = u64(0x9E3779B97F4A7C15 + x)
        mixed = u64(mixed ^ u64(x << 6))
        return u64((key - (mixed >> 8)) ^ mixed)
    if case in (5, 6):
        mixed = u64(u64(salt << 56) | (salt >> 8))
        return u64(((mixed | 0xAA) ^ key) - mixed)
    if case == 7:
        return u64(fib_mod93(salt) ^ key)
    if case == 8:
        return u64(ror64(salt, 12) ^ u64(key - (salt & 0xFFFFFF)))
    if case == 9:
        mixed = u64((salt >> 31) ^ salt)
        mixed = u64(mixed + u64(salt << 33))
        return u64(((mixed | 0xFF) ^ key) - mixed)
    return None


def fmt_decoded_state(value):
    if value is None:
        return "<unreadable>"
    return f"0x{value:x}({signed64(value)})"


def read_qwords(hprocess, addr, count):
    data = read_bytes(hprocess, addr, count * 8)
    if data is None or len(data) != count * 8:
        return None
    return [int.from_bytes(data[i * 8 : (i + 1) * 8], "little") for i in range(count)]


def log_qword_summary(log, hprocess, label, addr, count=12):
    if not is_user_pointer(addr):
        return
    values = read_qwords(hprocess, addr, count)
    if values is None:
        log(f"{label}@0x{addr:x}: unreadable")
        return
    parts = []
    for idx, value in enumerate(values):
        svalue = signed64(value)
        if -0x100000 <= svalue <= 0x100000:
            parts.append(f"+{idx * 8:02x}=0x{value:x}({svalue})")
        else:
            parts.append(f"+{idx * 8:02x}=0x{value:x}")
    log(f"{label}@0x{addr:x}: " + " ".join(parts))


def log_compare_objects(log, hprocess, ctx, rva):
    if rva in (0x91B6B, 0x91B8A, 0x91B94, 0x91BA8, 0x91BB3, 0x91BFE, 0x91C11):
        for label, addr in (
            ("cmp.rcx", ctx.Rcx),
            ("cmp.rbx", ctx.Rbx),
            ("cmp.r11", ctx.R11),
            ("cmp.locals_m40", ctx.Rbp - 0x40 if ctx.Rbp else 0),
            ("cmp.locals_p8", ctx.Rbp + 0x08 if ctx.Rbp else 0),
        ):
            log_qword_summary(log, hprocess, label, addr, 12)
        if is_user_pointer(ctx.Rcx) and is_user_pointer(ctx.Rbx):
            left = read_qwords(hprocess, ctx.Rcx, 12)
            right = read_qwords(hprocess, ctx.Rbx, 12)
            if left is not None and right is not None:
                diffs = []
                for idx, (a, b) in enumerate(zip(left, right)):
                    if a != b:
                        diffs.append(f"+{idx * 8:02x}:0x{a:x}->0x{b:x}")
                log("cmp.rcx_vs_rbx: " + (" ".join(diffs) if diffs else "equal"))
                log(
                    "cmp.decoded: "
                    f"rcx={fmt_decoded_state(decode_state_qwords(left))} "
                    f"rbx={fmt_decoded_state(decode_state_qwords(right))}"
                )


def log_probe_context(log, hprocess, ctx, rva, image_base, compact=False):
    log(f"probe rva=0x{rva:x}")
    log(fmt_regs(ctx, image_base))
    log_compare_objects(log, hprocess, ctx, rva)
    if compact:
        return
    if ctx.Rbp:
        log_mem_window(log, hprocess, "probe.locals", ctx.Rbp - 0x90, 0x140)
    if ctx.Rsp:
        log_mem_window(log, hprocess, "probe.stack", ctx.Rsp, 0x80)
    for reg_name, addr in (
        ("rcx", ctx.Rcx),
        ("rdx", ctx.Rdx),
        ("rbx", ctx.Rbx),
        ("r8", ctx.R8),
        ("r9", ctx.R9),
        ("r11", ctx.R11),
        ("r13", ctx.R13),
    ):
        log_mem_window(log, hprocess, f"probe.{reg_name}", addr, 0x80)


def guess_instruction_len(hprocess, addr):
    code = read_bytes(hprocess, addr, 16)
    if not code:
        return 1
    if code[0] == 0xE8:
        return 5
    if len(code) >= 2 and code[0] == 0xFF and code[1] in (0x15, 0x25):
        return 6
    if code[0] == 0x48 and len(code) >= 3 and code[1] == 0xFF and code[2] in (0x15, 0x25):
        return 7
    return 1


def parse_input_records(data, count):
    out = []
    rec_size = ctypes.sizeof(INPUT_RECORD)
    for idx in range(count):
        start = idx * rec_size
        end = start + rec_size
        if end > len(data):
            break
        rec = INPUT_RECORD.from_buffer_copy(data[start:end])
        if rec.EventType == KEY_EVENT:
            kev = rec.Event.KeyEvent
            ch = kev.UnicodeChar
            if ch == "\x00":
                ch_repr = ""
            elif ch == "\r":
                ch_repr = "\\r"
            elif ch == "\n":
                ch_repr = "\\n"
            else:
                ch_repr = ch
            out.append(
                f"#{idx}:KEY down={int(bool(kev.bKeyDown))} vk=0x{kev.wVirtualKeyCode:x} "
                f"scan=0x{kev.wVirtualScanCode:x} char={ch_repr!r} ctrl=0x{kev.dwControlKeyState:x}"
            )
        else:
            out.append(f"#{idx}:type=0x{rec.EventType:x}")
    return out


def log_call_arg_windows(log, hprocess, ctx, label, phase):
    for reg_name, addr in (
        ("rcx", ctx.Rcx),
        ("rdx", ctx.Rdx),
        ("r8", ctx.R8),
        ("r9", ctx.R9),
    ):
        log_mem_window(log, hprocess, f"api.{phase} {label}.{reg_name}", addr, 0x80)


def log_api_call(log, hprocess, ctx, rva, label, dump_args=False):
    log(
        f"api.call {label} rva=0x{rva:x} "
        f"rcx=0x{ctx.Rcx:x} rdx=0x{ctx.Rdx:x} r8=0x{ctx.R8:x} r9=0x{ctx.R9:x}"
    )
    if label == "WriteFile" and ctx.Rdx and ctx.R8:
        data = read_bytes(hprocess, ctx.Rdx, min(int(ctx.R8), 512))
        if data:
            log(f"api.call {label} data={fmt_bytes(data)}")
            log(f"api.call {label} text={data.decode('utf-8', errors='replace')!r}")
    elif label == "WriteConsoleW" and ctx.Rdx and ctx.R8:
        data = read_bytes(hprocess, ctx.Rdx, min(int(ctx.R8), 256) * 2)
        if data:
            log(f"api.call {label} text={data.decode('utf-16le', errors='replace')!r}")
    if dump_args:
        log_call_arg_windows(log, hprocess, ctx, label, "call")


def log_api_return(log, hprocess, ctx, label, args, dump_args=False):
    rcx, rdx, r8, r9 = args
    log(f"api.ret {label} rax=0x{ctx.Rax:x}")
    if dump_args:
        saved = type("SavedArgs", (), {})()
        saved.Rcx = rcx
        saved.Rdx = rdx
        saved.R8 = r8
        saved.R9 = r9
        log_call_arg_windows(log, hprocess, saved, label, "ret")
    if label in ("GetNumberOfConsoleInputEvents",):
        if rdx:
            count = read_u64(hprocess, rdx)
            if count is not None:
                log(f"api.ret {label} count_ptr=0x{rdx:x} dword=0x{count & 0xffffffff:x}")
    elif label in ("ReadConsoleInputW", "PeekConsoleInputA"):
        count = 0
        if r9:
            raw_count = read_u64(hprocess, r9)
            if raw_count is not None:
                count = raw_count & 0xFFFFFFFF
                log(f"api.ret {label} count_ptr=0x{r9:x} dword={count}")
        max_records = min(count or int(r8 or 0), int(r8 or 0), 16)
        size = max_records * ctypes.sizeof(INPUT_RECORD)
        data = read_bytes(hprocess, rdx, size) if rdx and size else None
        if data:
            for line in parse_input_records(data, max_records):
                log(f"api.ret {label} {line}")
    elif label == "ReadConsoleW":
        count = 0
        if r9:
            raw_count = read_u64(hprocess, r9)
            if raw_count is not None:
                count = raw_count & 0xFFFFFFFF
                log(f"api.ret {label} count_ptr=0x{r9:x} chars={count}")
        char_count = min(count or int(r8 or 0), int(r8 or 0), 256)
        data = read_bytes(hprocess, rdx, char_count * 2) if rdx and char_count else None
        if data:
            log(f"api.ret {label} text={data.decode('utf-16le', errors='replace')!r}")
    elif label == "ReadFile":
        count = 0
        if r9:
            raw_count = read_u64(hprocess, r9)
            if raw_count is not None:
                count = raw_count & 0xFFFFFFFF
                log(f"api.ret {label} count_ptr=0x{r9:x} bytes={count}")
        data = read_bytes(hprocess, rdx, min(count or int(r8 or 0), int(r8 or 0), 256)) if rdx and r8 else None
        if data:
            log(f"api.ret {label} data={fmt_bytes(data)}")


def log_target_context(log, hprocess, ctx, rva, image_base):
    if rva in (0xF6F4, 0xA0B30):
        prefix = f"rva_{rva:x}"
        dump_vector(log, hprocess, "arg_rcx_vec", ctx.Rcx, prefix)
        dump_vector(log, hprocess, "arg_rdx_vec", ctx.Rdx, prefix)
        dump_vector(log, hprocess, "arg_r8_vec", ctx.R8, prefix)
    elif rva in (0xA0D55, 0xF6F9):
        prefix = f"rva_{rva:x}"
        dump_vector(log, hprocess, "ret_rdi_vec", ctx.Rdi, prefix)
        dump_vector(log, hprocess, "ret_rsi_vec", ctx.Rsi, prefix)
    elif rva in (0x113E9, 0x11404, 0x11407, 0x1140D, 0xF751):
        prefix = f"rva_{rva:x}"
        dump_vector(log, hprocess, "rdi_vec", ctx.Rdi, prefix)
        dump_vector(log, hprocess, "rcx_vec", ctx.Rcx, prefix)
    elif rva == 0x8ED10:
        code = read_bytes(hprocess, ctx.Rip, 32)
        log(f"rip.bytes: {fmt_bytes(code)}")
        stack = read_bytes(hprocess, ctx.Rsp, 0x80)
        if stack:
            for off in range(0, len(stack), 8):
                val = int.from_bytes(stack[off : off + 8], "little")
                log(f"stack+0x{off:x}=0x{val:x}")
            ret = int.from_bytes(stack[0:8], "little")
            caller = read_bytes(hprocess, ret - 16, 48)
            log(f"caller.bytes@0x{ret - 16:x}: {fmt_bytes(caller)}")
    elif rva in (0x57E0, 0x8EB83, 0x8EB93, 0x8EB98, 0x8EBA0):
        code = read_bytes(hprocess, ctx.Rip, 32)
        log(f"rip.bytes: {fmt_bytes(code)}")
        if image_base <= ctx.R15 < image_base + 0x200000:
            pass
        elif ctx.R15:
            flag_178 = read_u64(hprocess, ctx.R15 + 0x178)
            flag_199 = read_bytes(hprocess, ctx.R15 + 0x199, 1)
            if flag_178 is not None or flag_199 is not None:
                log(f"payload_state: [r15+178]=0x{flag_178:x} [r15+199]={fmt_bytes(flag_199)}")
        stack = read_bytes(hprocess, ctx.Rsp, 0x60)
        if stack:
            for off in range(0, len(stack), 8):
                val = int.from_bytes(stack[off : off + 8], "little")
                log(f"stack+0x{off:x}=0x{val:x}")
    elif rva in (0x865DE, 0x865FA, 0x88328, 0x8BABF):
        code = read_bytes(hprocess, ctx.Rip, 32)
        log(f"rip.bytes: {fmt_bytes(code)}")
        ex_ptrs = ctx.Rdi
        exrec = read_u64(hprocess, ex_ptrs)
        ctxptr = read_u64(hprocess, ex_ptrs + 8)
        log(f"exception_ptrs=0x{ex_ptrs:x} exrec=0x{exrec or 0:x} ctx=0x{ctxptr or 0:x}")
        if ctxptr:
            saved_rip = read_u64(hprocess, ctxptr + 0xF8)
            saved_rsp = read_u64(hprocess, ctxptr + 0x98)
            saved_eflags = read_u64(hprocess, ctxptr + 0x44)
            log(f"saved_context rip=0x{saved_rip or 0:x} rsp=0x{saved_rsp or 0:x} eflags=0x{saved_eflags or 0:x}")
            saved_regs = {}
            for reg_name, reg_off in (
                ("rax", 0x78),
                ("rcx", 0x80),
                ("rdx", 0x88),
                ("rbx", 0x90),
                ("rbp", 0xA0),
                ("rsi", 0xA8),
                ("rdi", 0xB0),
                ("r8", 0xB8),
                ("r9", 0xC0),
                ("r10", 0xC8),
                ("r11", 0xD0),
                ("r12", 0xD8),
                ("r13", 0xE0),
                ("r14", 0xE8),
                ("r15", 0xF0),
            ):
                val = read_u64(hprocess, ctxptr + reg_off)
                saved_regs[reg_name] = val or 0
            log("saved_context.regs " + " ".join(f"{name}=0x{value:x}" for name, value in saved_regs.items()))
            if saved_rip:
                saved_code = read_bytes(hprocess, saved_rip, 32)
                log(f"saved_context.rip.bytes: {fmt_bytes(saved_code)}")
        if rva == 0x865DE:
            text = read_bytes(hprocess, image_base + 0x1000, 0x140000)
            if text:
                dump_dir = Path("trace_dumps")
                dump_dir.mkdir(exist_ok=True)
                out = dump_dir / "text_at_865de.bin"
                out.write_bytes(text)
                log(f"text.dump: {out}")
    elif rva in (0x85BA0, 0x85CC5, 0x85DEE, 0x85DFF, 0x85E05, 0x85E77, 0x860AE):
        ex_ptrs = ((~ctx.Rcx) & MASK64) if rva == 0x85BA0 else ctx.Rdi
        exrec = read_u64(hprocess, ex_ptrs) if ex_ptrs else None
        ctxptr = read_u64(hprocess, ex_ptrs + 8) if ex_ptrs else None
        code = read_u32(hprocess, exrec) if exrec else None
        saved_rip = read_u64(hprocess, ctxptr + CONTEXT.Rip.offset) if ctxptr else None
        saved_rsp = read_u64(hprocess, ctxptr + CONTEXT.Rsp.offset) if ctxptr else None
        rip_part = f" saved_rip=0x{saved_rip:x}" if saved_rip else " saved_rip=<none>"
        if saved_rip and image_base <= saved_rip < image_base + 0x200000:
            rip_part += f"(+0x{saved_rip - image_base:x})"
        code_part = f" code=0x{code:x}" if code is not None else " code=<unreadable>"
        log(
            f"handler.exception ex_ptrs=0x{ex_ptrs:x} exrec=0x{exrec or 0:x} ctx=0x{ctxptr or 0:x}"
            f"{code_part}{rip_part} saved_rsp=0x{saved_rsp or 0:x}"
        )
        if saved_rip:
            saved_code = read_bytes(hprocess, saved_rip, 16)
            log(f"handler.saved_rip.bytes: {fmt_bytes(saved_code)}")
    elif rva == 0x7A9D0:
        text = read_bytes(hprocess, image_base + 0x1000, 0x140000)
        if text:
            dump_dir = Path("trace_dumps")
            dump_dir.mkdir(exist_ok=True)
            out = dump_dir / "text_at_7a9d0.bin"
            out.write_bytes(text)
            log(f"text.dump: {out}")
        for name, section_rva, section_size in (
            ("rdata", 0x140000, 0x17000),
            ("data", 0x157000, 0x10000),
            ("pdata", 0x165000, 0x4000),
            ("reloc", 0x16A000, 0x3000),
        ):
            data = read_bytes(hprocess, image_base + section_rva, section_size)
            if data:
                dump_dir = Path("trace_dumps")
                dump_dir.mkdir(exist_ok=True)
                out = dump_dir / f"{name}_at_7a9d0.bin"
                out.write_bytes(data)
                log(f"{name}.dump: {out}")


def main():
    exe = Path(sys.argv[1] if len(sys.argv) > 1 else "samples/extracted/crackme_NoVM.exe").resolve()
    log_path = Path("debug_trace.log")
    log_file = log_path.open("w", encoding="utf-8")

    def log(message):
        log_file.write(message + "\n")
        log_file.flush()

    default_bp_rvas = {
        0xEF2A: "call_exithelper_ef2a",
        0xF7B4: "call_exithelper_f7b4",
        0x1007B: "call_exithelper_1007b",
        0x14319: "status_rdi_14319",
        0x143F0: "status_rdi_143f0",
        0x14486: "status_rsi_14486",
        0x7A9D0: "main_junk_entry",
    }
    bp_rvas = dict(default_bp_rvas)
    patch_r8_to_rdx = set()
    patch_footer_key = set()
    protect_rvas = set()
    skip_ret_rvas = set()
    redirects = {}
    reg_sets = {}
    image_reg_sets = {}
    reg_copies = {}
    reg_add_sets = {}
    mem_writes = {}
    image_ptr_writes = {}
    alloc_list_actions = {}
    alloc_score_list_actions = {}
    alloc_event_result_list_actions = {}
    reg_mem_writes = {}
    reg_mem_writes_by_hit = {}
    mem_logs = {}
    detach_after = set()
    late_breakpoints = {}
    deferred_late_triggers = set()
    deferred_action_rvas = set()
    savedrip_bp_triggers = {}
    savedrip_bp_targets = {}
    stop_savedrip_at = set()
    send_keys_at = {}
    sent_keys_at = set()
    send_keys_at_hits = {}
    send_key_hit_counts = {}
    sent_keys_at_hits = set()
    skip_savedrip_abs = {}
    skip_savedrip_rva = {}
    skip_savedrip_rva_ret = {}
    log_savedrip_rva = {}
    skip_savedrip_outside = set()
    payload_breakpoints = set()
    hw_bp_rvas = []
    late_hw_breakpoints = {}
    watch_rvas = []
    late_watchpoints = {}
    hw_only_rvas = set()
    auto_skip_illegal = False
    quiet_illegal = False
    quiet_savedrip = False
    pipe_stdio = False
    pipe_stdin_only = False
    stdin_bytes = None
    emulate_clean_debug = False
    clean_code_integrity_options = 0
    probe_rvas = set()
    compact_probe = False
    chunk_dump = False
    chunk_dump_hits = {}
    api_trace_rvas = {}
    func_trace_rvas = {}
    mem_trace_labels = set()
    trace_call_limits = {}
    step_requests = {}
    active_steps = {}
    for raw in sys.argv[2:]:
        if raw == "no_defaults":
            bp_rvas = {}
            continue
        if raw == "pipe_stdio":
            pipe_stdio = True
            continue
        if raw.startswith("stdin:"):
            pipe_stdio = True
            stdin_bytes = codecs.decode(raw.split(":", 1)[1], "unicode_escape").encode("utf-8")
            continue
        if raw.startswith("stdin_only:"):
            pipe_stdin_only = True
            stdin_bytes = codecs.decode(raw.split(":", 1)[1], "unicode_escape").encode("utf-8")
            continue
        if raw == "auto_skip_illegal":
            auto_skip_illegal = True
            continue
        if raw == "quiet_illegal":
            quiet_illegal = True
            continue
        if raw == "quiet_savedrip":
            quiet_savedrip = True
            continue
        if raw == "verbose_savedrip":
            quiet_savedrip = False
            continue
        if raw == "chunk_dump":
            chunk_dump = True
            continue
        if raw == "compact_probe":
            compact_probe = True
            continue
        if raw == "emulate_clean_debug":
            emulate_clean_debug = True
            continue
        if raw.startswith("code_integrity_options:"):
            clean_code_integrity_options = int(raw.split(":", 1)[1], 0)
            continue
        if raw == "trace_console_api":
            api_trace_rvas.update(
                {
                    0x133F83: "GetNumberOfConsoleInputEvents",
                    0x133FBC: "GetNumberOfConsoleInputEvents",
                    0x13402C: "PeekConsoleInputA",
                    0x13406B: "PeekConsoleInputA",
                    0x1340B8: "ReadConsoleInputW",
                    0x1340F7: "ReadConsoleInputW",
                    0x138E79: "ReadConsoleW",
                    0x138848: "ReadFile",
                    0x1389F2: "ReadFile",
                    0x138ECB: "ReadFile",
                    0x13CCB9: "WriteConsoleW",
                    0x13CD27: "WriteConsoleW",
                    0x132087: "WriteFile",
                    0x1320CD: "WriteFile",
                    0x13226B: "WriteFile",
                    0x132386: "WriteFile",
                    0x1324EF: "WriteFile",
                    0x13295D: "WriteFile",
                }
            )
            late_breakpoints.setdefault(0x8EBA0, []).extend(api_trace_rvas)
            continue
        if raw.startswith("trace_api:"):
            _, rva_text, label = raw.split(":", 2)
            rva = int(rva_text, 16)
            api_trace_rvas[rva] = label
            late_breakpoints.setdefault(0x8EBA0, []).append(rva)
            continue
        if raw == "trace_wrapper_funcs":
            func_trace_rvas.update(
                {
                    0x94390: "wrap_94390",
                    0x94410: "wrap_94410",
                    0x94510: "wrap_94510",
                    0x94690: "wrap_94690",
                    0x94710: "wrap_94710",
                    0x94810: "wrap_94810",
                    0x94890: "wrap_94890",
                    0x95380: "wrap_95380",
                    0x7DBE0: "mix_7dbe0",
                    0x7FFB0: "vec_7ffb0",
                    0x84EA0: "mix_84ea0",
                    0x96800: "entropy_96800",
                    0x9FF4C: "syscall_9ff4c",
                }
            )
            late_breakpoints.setdefault(0x8EBA0, []).extend(func_trace_rvas)
            continue
        if raw.startswith("trace_func:"):
            _, rva_text, label = raw.split(":", 2)
            rva = int(rva_text, 16)
            func_trace_rvas[rva] = label
            late_breakpoints.setdefault(0x8EBA0, []).append(rva)
            continue
        if raw.startswith("trace_func_mem:"):
            _, rva_text, label = raw.split(":", 2)
            rva = int(rva_text, 16)
            func_trace_rvas[rva] = label
            mem_trace_labels.add(label)
            late_breakpoints.setdefault(0x8EBA0, []).append(rva)
            continue
        if raw.startswith("trace_func_mem_limit:"):
            _, rva_text, limit_text, label = raw.split(":", 3)
            rva = int(rva_text, 16)
            func_trace_rvas[rva] = label
            mem_trace_labels.add(label)
            trace_call_limits[label] = int(limit_text, 10)
            late_breakpoints.setdefault(0x8EBA0, []).append(rva)
            continue
        if raw == "final_bypass":
            quiet_illegal = True
            quiet_savedrip = True
            patch_footer_key.add(0xF6F4)
            protect_rvas.add(0x100F4)
            late_hw_breakpoints.setdefault(0x100F4, []).append(0x8EBA0)
            late_breakpoints.setdefault(0x8EBA0, []).extend((0x7ED95, 0x7EDF7, 0x7EEAA, 0x865DE))
            reg_sets.setdefault(0x7ED95, []).append(("Rbx", 0))
            reg_sets.setdefault(0x7EDF7, []).append(("Rax", 0xFFFFFFFFC0000001))
            reg_sets.setdefault(0x7EEAA, []).append(("Rbx", 0))
            deferred_late_triggers.add(0x865DE)
            savedrip_bp_triggers.setdefault(0x865DE, []).append(0x865DE)
            ntdll_base = ctypes.WinDLL("ntdll.dll")._handle
            skip_savedrip_abs.setdefault(0x865DE, set()).add(ntdll_base + 0x1D200)
            skip_savedrip_rva.setdefault(0x865DE, {})[0x94710] = 0xFFFFFFFFC0000001
            skip_savedrip_rva.setdefault(0x865DE, {})[0x94690] = 0xFFFFFFFFC0000001
            late_breakpoints.setdefault(0x865DE, []).extend((0x906C5, 0x90700))
            reg_sets.setdefault(0x906C5, []).append(("EFlags", 0x246))
            reg_sets.setdefault(0x90700, []).append(("EFlags", 0x246))
            for patch_rva in (0x90FBC, 0x90FD8, 0x90FDE, 0x90FE5):
                reg_sets.setdefault(patch_rva, []).extend((("Rbx", 0), ("Rdi", 0)))
            reg_sets.setdefault(0x9101F, []).extend(
                (("Rax", 0xFFFFFFFFC0000001), ("Rbx", 0), ("Rdi", 0))
            )
            reg_sets.setdefault(0x91C11, []).append(("EFlags", 0x246))
            continue
        if raw == "probe_password":
            probe_rvas.update(
                (
                    0x91202,
                    0x91221,
                    0x91255,
                    0x914CB,
                    0x91541,
                    0x917AE,
                    0x919E8,
                    0x919F8,
                    0x91B6B,
                    0x91B8A,
                    0x91B94,
                    0x91BA8,
                    0x91BB3,
                    0x91BFE,
                    0x91C11,
                )
            )
            continue
        if raw.startswith("probe_rva:"):
            probe_rvas.update(int(part, 16) for part in raw.split(":", 1)[1].split(",") if part)
            continue
        if raw.startswith("step_at:"):
            _, rva_text, count_text = raw.split(":", 2)
            step_requests[int(rva_text, 16)] = int(count_text, 0)
            continue
        if raw.startswith("patch_r8_rdx:"):
            patch_r8_to_rdx.add(int(raw.split(":", 1)[1], 16))
            continue
        if raw.startswith("patch_footer_key:"):
            patch_footer_key.add(int(raw.split(":", 1)[1], 16))
            continue
        if raw.startswith("protect_text:"):
            protect_rvas.add(int(raw.split(":", 1)[1], 16))
            continue
        if raw.startswith("skip_ret:"):
            skip_ret_rvas.add(int(raw.split(":", 1)[1], 16))
            continue
        if raw.startswith("redirect:"):
            _, src, dst = raw.split(":", 2)
            redirects[int(src, 16)] = int(dst, 16)
            continue
        if raw.startswith("detach_after:"):
            detach_after.add(int(raw.split(":", 1)[1], 16))
            continue
        if raw.startswith("defer_detach:"):
            target_rva = int(raw.split(":", 1)[1], 16)
            detach_after.add(target_rva)
            deferred_action_rvas.add(target_rva)
            continue
        if raw.startswith("late_bp:"):
            _, trigger, targets = raw.split(":", 2)
            late_breakpoints.setdefault(int(trigger, 16), []).extend(int(part, 16) for part in targets.split(",") if part)
            continue
        if raw.startswith("chain_bp:"):
            _, trigger, targets = raw.split(":", 2)
            trigger_rva = int(trigger, 16)
            deferred_late_triggers.add(trigger_rva)
            late_breakpoints.setdefault(trigger_rva, []).extend(int(part, 16) for part in targets.split(",") if part)
            continue
        if raw.startswith("chain_detach:"):
            _, trigger, target = raw.split(":", 2)
            trigger_rva = int(trigger, 16)
            target_rva = int(target, 16)
            deferred_late_triggers.add(trigger_rva)
            late_breakpoints.setdefault(trigger_rva, []).append(target_rva)
            detach_after.add(target_rva)
            deferred_action_rvas.add(target_rva)
            continue
        if raw.startswith("chain_redirect:"):
            _, trigger, src, dst = raw.split(":", 3)
            trigger_rva = int(trigger, 16)
            src_rva = int(src, 16)
            deferred_late_triggers.add(trigger_rva)
            late_breakpoints.setdefault(trigger_rva, []).append(src_rva)
            redirects[src_rva] = int(dst, 16)
            deferred_action_rvas.add(src_rva)
            continue
        if raw.startswith("savedrip_bp:"):
            _, trigger, targets = raw.split(":", 2)
            savedrip_bp_triggers.setdefault(int(trigger, 16), []).extend(
                int(part, 16) for part in targets.split(",") if part
            )
            continue
        if raw.startswith("stop_savedrip_at:"):
            stop_savedrip_at.add(int(raw.split(":", 1)[1], 16))
            continue
        if raw.startswith("send_keys_at:"):
            _, target, text = raw.split(":", 2)
            send_keys_at[int(target, 16)] = codecs.decode(text, "unicode_escape")
            continue
        if raw.startswith("send_keys_at_hit:"):
            _, target, hit_count, text = raw.split(":", 3)
            send_keys_at_hits.setdefault(int(target, 16), []).append(
                (int(hit_count, 0), codecs.decode(text, "unicode_escape"))
            )
            continue
        if raw.startswith("skip_savedrip_abs:"):
            _, trigger, target = raw.split(":", 2)
            skip_savedrip_abs.setdefault(int(trigger, 16), set()).add(int(target, 16))
            continue
        if raw.startswith("skip_savedrip_rva:"):
            _, trigger, target, value = raw.split(":", 3)
            skip_savedrip_rva.setdefault(int(trigger, 16), {})[int(target, 16)] = int(value, 16)
            continue
        if raw.startswith("skip_savedrip_rva_ret:"):
            _, trigger, target, ret, value = raw.split(":", 4)
            skip_savedrip_rva_ret.setdefault(int(trigger, 16), {}).setdefault(int(target, 16), {})[
                int(ret, 16)
            ] = int(value, 16)
            continue
        if raw.startswith("log_savedrip_rva:"):
            _, trigger, targets = raw.split(":", 2)
            log_savedrip_rva.setdefault(int(trigger, 16), set()).update(
                int(part, 16) for part in targets.split(",") if part
            )
            continue
        if raw.startswith("clear_skip_savedrip_rva:"):
            _, trigger, target = raw.split(":", 2)
            skips = skip_savedrip_rva.get(int(trigger, 16))
            if skips is not None:
                skips.pop(int(target, 16), None)
            continue
        if raw.startswith("skip_savedrip_outside:"):
            skip_savedrip_outside.add(int(raw.split(":", 1)[1], 16))
            continue
        if raw.startswith("payload_bp:"):
            payload_breakpoints.add(int(raw.split(":", 1)[1], 16))
            continue
        if raw.startswith("hw_bp:"):
            hw_bp_rvas.extend(int(part, 16) for part in raw.split(":", 1)[1].split(",") if part)
            continue
        if raw.startswith("watch_rva:"):
            parts = raw.split(":")
            if len(parts) not in (3, 4):
                raise ValueError("watch_rva syntax: watch_rva:<target_rva>:<size>[:write|rw]")
            kind = parts[3] if len(parts) == 4 else HW_KIND_RW
            watch_rvas.append((int(parts[1], 16), kind, int(parts[2], 0)))
            continue
        if raw.startswith("late_hw_bp:"):
            _, trigger, targets = raw.split(":", 2)
            late_hw_breakpoints.setdefault(int(trigger, 16), []).extend(int(part, 16) for part in targets.split(",") if part)
            continue
        if raw.startswith("late_watch_rva:"):
            parts = raw.split(":")
            if len(parts) not in (4, 5):
                raise ValueError(
                    "late_watch_rva syntax: late_watch_rva:<trigger_rva>:<target_rva>:<size>[:write|rw]"
                )
            kind = parts[4] if len(parts) == 5 else HW_KIND_RW
            late_watchpoints.setdefault(int(parts[1], 16), []).append(
                (int(parts[2], 16), kind, int(parts[3], 0))
            )
            continue
        if raw.startswith("late_hw_detach:"):
            _, trigger, target = raw.split(":", 2)
            target_rva = int(target, 16)
            late_hw_breakpoints.setdefault(int(trigger, 16), []).append(target_rva)
            detach_after.add(target_rva)
            hw_only_rvas.add(target_rva)
            continue
        if raw.startswith("late_hw_skip:"):
            _, trigger, target = raw.split(":", 2)
            target_rva = int(target, 16)
            late_hw_breakpoints.setdefault(int(trigger, 16), []).append(target_rva)
            skip_ret_rvas.add(target_rva)
            hw_only_rvas.add(target_rva)
            continue
        if raw.startswith("late_hw_redirect:"):
            _, trigger, src, dst = raw.split(":", 3)
            src_rva = int(src, 16)
            late_hw_breakpoints.setdefault(int(trigger, 16), []).append(src_rva)
            redirects[src_rva] = int(dst, 16)
            hw_only_rvas.add(src_rva)
            continue
        if raw.startswith("late_hw_set:"):
            _, trigger, target, reg, value = raw.split(":", 4)
            target_rva = int(target, 16)
            late_hw_breakpoints.setdefault(int(trigger, 16), []).append(target_rva)
            reg_sets.setdefault(target_rva, []).append((reg, int(value, 16)))
            hw_only_rvas.add(target_rva)
            continue
        if raw.startswith("late_set:"):
            _, trigger, target, reg, value = raw.split(":", 4)
            target_rva = int(target, 16)
            late_breakpoints.setdefault(int(trigger, 16), []).append(target_rva)
            reg_sets.setdefault(target_rva, []).append((reg, int(value, 16)))
            continue
        if raw.startswith("defer_set:"):
            _, target, reg, value = raw.split(":", 3)
            reg_sets.setdefault(int(target, 16), []).append((reg, int(value, 16)))
            continue
        if raw.startswith("set_image_at:"):
            _, target, reg, value = raw.split(":", 3)
            image_reg_sets.setdefault(int(target, 16), []).append((reg, int(value, 16)))
            continue
        if raw.startswith("clear_set:"):
            target_rva = int(raw.split(":", 1)[1], 16)
            reg_sets.pop(target_rva, None)
            image_reg_sets.pop(target_rva, None)
            continue
        if raw.startswith("copy_reg:"):
            _, target, dst, src = raw.split(":", 3)
            reg_copies.setdefault(int(target, 16), []).append((dst, src))
            continue
        if raw.startswith("set_reg_add:"):
            _, target, dst, base, offset = raw.split(":", 4)
            reg_add_sets.setdefault(int(target, 16), []).append((dst, base, int(offset, 0)))
            continue
        if raw.startswith("chain_set:"):
            _, trigger, target, reg, value = raw.split(":", 4)
            trigger_rva = int(trigger, 16)
            target_rva = int(target, 16)
            deferred_late_triggers.add(trigger_rva)
            late_breakpoints.setdefault(trigger_rva, []).append(target_rva)
            reg_sets.setdefault(target_rva, []).append((reg, int(value, 16)))
            continue
        if raw.startswith("write_rva_at:"):
            _, target, write_target, hex_data = raw.split(":", 3)
            target_rva = int(target, 16)
            mem_writes.setdefault(target_rva, []).append(
                (int(write_target, 16), bytes.fromhex(hex_data.replace("_", "")))
            )
            continue
        if raw.startswith("write_image_ptr_at:"):
            _, target, write_target, value_rva = raw.split(":", 3)
            target_rva = int(target, 16)
            image_ptr_writes.setdefault(target_rva, []).append(
                (int(write_target, 16), int(value_rva, 16))
            )
            continue
        if raw.startswith("alloc_list_at:"):
            _, target, callbacks = raw.split(":", 2)
            target_rva = int(target, 16)
            alloc_list_actions.setdefault(target_rva, []).extend(
                int(part, 16) for part in callbacks.split(",") if part
            )
            continue
        if raw.startswith("alloc_score_list_at:"):
            _, target, values = raw.split(":", 2)
            target_rva = int(target, 16)
            alloc_score_list_actions.setdefault(target_rva, []).extend(
                int(part, 0) for part in values.split(",") if part
            )
            continue
        if raw.startswith("alloc_event_result_list_at:"):
            _, target, values = raw.split(":", 2)
            target_rva = int(target, 16)
            alloc_event_result_list_actions.setdefault(target_rva, []).extend(
                int(part, 0) for part in values.split(",") if part
            )
            continue
        if raw.startswith("write_reg_at:"):
            _, target, reg, offset, hex_data = raw.split(":", 4)
            target_rva = int(target, 16)
            reg_mem_writes.setdefault(target_rva, []).append(
                (reg, int(offset, 0), bytes.fromhex(hex_data.replace("_", "")))
            )
            continue
        if raw.startswith("write_reg_at_hit:"):
            _, target, hit_count, reg, offset, hex_data = raw.split(":", 5)
            target_rva = int(target, 16)
            reg_mem_writes_by_hit.setdefault(target_rva, []).append(
                (int(hit_count, 0), reg, int(offset, 0), bytes.fromhex(hex_data.replace("_", "")))
            )
            continue
        if raw.startswith("late_write_rva:"):
            _, trigger, target, write_target, hex_data = raw.split(":", 4)
            trigger_rva = int(trigger, 16)
            target_rva = int(target, 16)
            late_breakpoints.setdefault(trigger_rva, []).append(target_rva)
            mem_writes.setdefault(target_rva, []).append(
                (int(write_target, 16), bytes.fromhex(hex_data.replace("_", "")))
            )
            continue
        if raw.startswith("late_write_image_ptr:"):
            _, trigger, target, write_target, value_rva = raw.split(":", 4)
            trigger_rva = int(trigger, 16)
            target_rva = int(target, 16)
            late_breakpoints.setdefault(trigger_rva, []).append(target_rva)
            image_ptr_writes.setdefault(target_rva, []).append(
                (int(write_target, 16), int(value_rva, 16))
            )
            continue
        if raw.startswith("late_write_reg:"):
            _, trigger, target, reg, offset, hex_data = raw.split(":", 5)
            trigger_rva = int(trigger, 16)
            target_rva = int(target, 16)
            late_breakpoints.setdefault(trigger_rva, []).append(target_rva)
            reg_mem_writes.setdefault(target_rva, []).append(
                (reg, int(offset, 0), bytes.fromhex(hex_data.replace("_", "")))
            )
            continue
        if raw.startswith("late_write_reg_hit:"):
            _, trigger, target, hit_count, reg, offset, hex_data = raw.split(":", 6)
            trigger_rva = int(trigger, 16)
            target_rva = int(target, 16)
            late_breakpoints.setdefault(trigger_rva, []).append(target_rva)
            reg_mem_writes_by_hit.setdefault(target_rva, []).append(
                (int(hit_count, 0), reg, int(offset, 0), bytes.fromhex(hex_data.replace("_", "")))
            )
            continue
        if raw.startswith("log_rva_at:"):
            _, target, log_target, size_text = raw.split(":", 3)
            target_rva = int(target, 16)
            mem_logs.setdefault(target_rva, []).append((int(log_target, 16), int(size_text, 0)))
            continue
        if raw.startswith("late_log_rva:"):
            _, trigger, target, log_target, size_text = raw.split(":", 4)
            trigger_rva = int(trigger, 16)
            target_rva = int(target, 16)
            late_breakpoints.setdefault(trigger_rva, []).append(target_rva)
            mem_logs.setdefault(target_rva, []).append((int(log_target, 16), int(size_text, 0)))
            continue
        rva = int(raw, 16)
        bp_rvas[rva] = f"extra_{rva:x}"
    for rva in patch_r8_to_rdx:
        bp_rvas[rva] = f"patch_r8_rdx_{rva:x}"
    for rva in patch_footer_key:
        bp_rvas[rva] = f"patch_footer_key_{rva:x}"
    for rva in protect_rvas:
        bp_rvas[rva] = f"protect_text_{rva:x}"
    for rva in skip_ret_rvas:
        if rva not in hw_only_rvas:
            bp_rvas[rva] = f"skip_ret_{rva:x}"
    for rva, dst in redirects.items():
        if rva in deferred_action_rvas:
            continue
        if rva not in hw_only_rvas:
            bp_rvas[rva] = f"redirect_{rva:x}_to_{dst:x}"
    for rva in detach_after:
        if rva in deferred_action_rvas:
            continue
        if rva not in hw_only_rvas:
            bp_rvas[rva] = f"detach_after_{rva:x}"
    for rva in mem_writes:
        if all(rva not in targets for targets in late_breakpoints.values()):
            bp_rvas[rva] = f"write_rva_at_{rva:x}"
    for rva in image_ptr_writes:
        if all(rva not in targets for targets in late_breakpoints.values()):
            bp_rvas[rva] = f"write_image_ptr_at_{rva:x}"
    for rva in alloc_list_actions:
        if all(rva not in targets for targets in late_breakpoints.values()):
            bp_rvas[rva] = f"alloc_list_at_{rva:x}"
    for rva in alloc_score_list_actions:
        if all(rva not in targets for targets in late_breakpoints.values()):
            bp_rvas[rva] = f"alloc_score_list_at_{rva:x}"
    for rva in alloc_event_result_list_actions:
        if all(rva not in targets for targets in late_breakpoints.values()):
            bp_rvas[rva] = f"alloc_event_result_list_at_{rva:x}"
    for rva in reg_mem_writes:
        if all(rva not in targets for targets in late_breakpoints.values()):
            bp_rvas[rva] = f"write_reg_at_{rva:x}"
    for rva in reg_mem_writes_by_hit:
        if all(rva not in targets for targets in late_breakpoints.values()):
            bp_rvas[rva] = f"write_reg_at_hit_{rva:x}"
    for rva in image_reg_sets:
        if all(rva not in targets for targets in late_breakpoints.values()):
            bp_rvas[rva] = f"set_image_at_{rva:x}"
    for rva in reg_add_sets:
        if all(rva not in targets for targets in late_breakpoints.values()):
            bp_rvas[rva] = f"set_reg_add_{rva:x}"
    for rva in mem_logs:
        if all(rva not in targets for targets in late_breakpoints.values()):
            bp_rvas[rva] = f"log_rva_at_{rva:x}"
    for rva in late_breakpoints:
        if rva in deferred_late_triggers:
            continue
        if rva not in payload_breakpoints:
            bp_rvas[rva] = f"late_trigger_{rva:x}"
    si = STARTUPINFO()
    si.cb = ctypes.sizeof(si)
    child_stdin_read = wintypes.HANDLE()
    child_stdin_write = wintypes.HANDLE()
    child_stdout_read = wintypes.HANDLE()
    child_stdout_write = wintypes.HANDLE()
    child_nul = wintypes.HANDLE()
    stdout_chunks = []
    stdout_thread = None
    inherit_handles = False
    if pipe_stdio or pipe_stdin_only:
        sa = SECURITY_ATTRIBUTES()
        sa.nLength = ctypes.sizeof(sa)
        sa.bInheritHandle = True
        if pipe_stdio:
            check(kernel32.CreatePipe(ctypes.byref(child_stdout_read), ctypes.byref(child_stdout_write), ctypes.byref(sa), 0), "CreatePipe stdout")
            check(kernel32.SetHandleInformation(child_stdout_read, HANDLE_FLAG_INHERIT, 0), "SetHandleInformation stdout_read")
        else:
            child_nul = kernel32.CreateFileW(
                "NUL",
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ctypes.byref(sa),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
            if child_nul == wintypes.HANDLE(-1).value:
                raise ctypes.WinError(ctypes.get_last_error())
        check(kernel32.CreatePipe(ctypes.byref(child_stdin_read), ctypes.byref(child_stdin_write), ctypes.byref(sa), 0), "CreatePipe stdin")
        check(kernel32.SetHandleInformation(child_stdin_write, HANDLE_FLAG_INHERIT, 0), "SetHandleInformation stdin_write")
        si.dwFlags |= STARTF_USESTDHANDLES
        si.hStdInput = child_stdin_read
        si.hStdOutput = child_stdout_write if pipe_stdio else child_nul
        si.hStdError = child_stdout_write if pipe_stdio else child_nul
        inherit_handles = True
    pi = PROCESS_INFORMATION()
    cmd = ctypes.create_unicode_buffer(f'"{exe}"')
    check(
        kernel32.CreateProcessW(
            None,
            cmd,
            None,
            None,
            inherit_handles,
            DEBUG_ONLY_THIS_PROCESS | CREATE_NO_WINDOW,
            None,
            str(exe.parent),
            ctypes.byref(si),
            ctypes.byref(pi),
        ),
        "CreateProcessW",
    )
    if pipe_stdio or pipe_stdin_only:
        if pipe_stdio:
            kernel32.CloseHandle(child_stdout_write)
        elif child_nul:
            kernel32.CloseHandle(child_nul)
        kernel32.CloseHandle(child_stdin_read)

        if pipe_stdio:
            def read_stdout():
                buf = ctypes.create_string_buffer(4096)
                while True:
                    got = wintypes.DWORD()
                    ok = kernel32.ReadFile(child_stdout_read, buf, len(buf), ctypes.byref(got), None)
                    if not ok or got.value == 0:
                        break
                    chunk = bytes(buf.raw[: got.value])
                    stdout_chunks.append(chunk)
                    text = chunk.decode("utf-8", errors="replace")
                    log(f"stdout.chunk: {text!r}")

            stdout_thread = threading.Thread(target=read_stdout, daemon=True)
            stdout_thread.start()
        if stdin_bytes is not None:
            written = wintypes.DWORD()
            buf = ctypes.create_string_buffer(stdin_bytes)
            check(kernel32.WriteFile(child_stdin_write, buf, len(stdin_bytes), ctypes.byref(written), None), "WriteFile stdin")
            log(f"stdin.write len={written.value}")
            kernel32.CloseHandle(child_stdin_write)
            child_stdin_write = wintypes.HANDLE()

    image_base = None
    hprocess = None
    breakpoints = {}
    hw_breakpoints = {}
    api_return_probes = {}
    trace_call_counts = {}
    reg_mem_write_hit_counts = {}
    event = DEBUG_EVENT()
    seen = 0

    def install_software_breakpoints(target_rvas, reason):
        for target_rva in target_rvas:
            target_addr = image_base + target_rva
            if target_addr in breakpoints:
                continue
            try:
                saved = read_byte(hprocess, target_addr)
                write_byte(hprocess, target_addr, 0xCC)
            except OSError as exc:
                log(f"late_bp failed rva=0x{target_rva:x} addr=0x{target_addr:x} error={exc}")
                continue
            breakpoints[target_addr] = (saved, f"late_bp_{target_rva:x}_{reason}", target_rva)
            if not (quiet_savedrip and target_rva == 0x865DE and reason.startswith("after_savedrip_")):
                log(f"late_bp rva=0x{target_rva:x} addr=0x{target_addr:x} old=0x{saved:02x}")

    def install_savedrip_breakpoint(ctx, trigger_rva):
        saved_rip = read_saved_context_rip(hprocess, ctx)
        if not saved_rip:
            log(f"savedrip_bp failed trigger=0x{trigger_rva:x}: no saved rip")
            return
        if not (image_base <= saved_rip < image_base + 0x200000):
            log(f"savedrip_bp ignored trigger=0x{trigger_rva:x}: saved_rip=0x{saved_rip:x}")
            return
        if saved_rip in breakpoints:
            return
        saved_rva = saved_rip - image_base
        saved = read_byte(hprocess, saved_rip)
        if chunk_dump:
            chunk = read_bytes(hprocess, saved_rip, 0x100)
            if chunk:
                dump_dir = Path("trace_dumps") / "chunks"
                dump_dir.mkdir(parents=True, exist_ok=True)
                hit_count = chunk_dump_hits.get(saved_rva, 0) + 1
                chunk_dump_hits[saved_rva] = hit_count
                out = dump_dir / f"rva_{saved_rva:x}_{hit_count:03d}.bin"
                out.write_bytes(chunk)
                log(f"chunk.dump rva=0x{saved_rva:x} hit={hit_count} path={out}")
        write_byte(hprocess, saved_rip, 0xCC)
        breakpoints[saved_rip] = (saved, f"savedrip_bp_{saved_rva:x}_after_{trigger_rva:x}", saved_rva)
        savedrip_bp_targets[saved_rip] = list(savedrip_bp_triggers[trigger_rva])
        if not quiet_savedrip:
            log(f"savedrip_bp rva=0x{saved_rva:x} addr=0x{saved_rip:x} old=0x{saved:02x}")

    def key_info(ch):
        if ch in ("\r", "\n"):
            return VK_RETURN, False, "\r"
        packed = user32.VkKeyScanW(ch)
        if packed == -1:
            return None, False, ch
        return packed & 0xFF, bool((packed >> 8) & 1), ch

    def queue_console_text(text):
        records = []
        for ch in text:
            vk, shift, unicode_ch = key_info(ch)
            if vk is None:
                log(f"send_key skip char={ch!r}")
                continue
            scan = user32.MapVirtualKeyW(vk, 0) & 0xFFFF
            ctrl = SHIFT_PRESSED if shift else 0
            log(f"send_key char={ch!r} vk=0x{vk:x} shift={int(shift)}")
            for down in (True, False):
                rec = INPUT_RECORD()
                rec.EventType = KEY_EVENT
                rec.Event.KeyEvent.bKeyDown = bool(down)
                rec.Event.KeyEvent.wRepeatCount = 1
                rec.Event.KeyEvent.wVirtualKeyCode = vk
                rec.Event.KeyEvent.wVirtualScanCode = scan
                rec.Event.KeyEvent.UnicodeChar = unicode_ch
                rec.Event.KeyEvent.dwControlKeyState = ctrl
                records.append(rec)
        if not records:
            return True
        kernel32.FreeConsole()
        attached = kernel32.AttachConsole(pi.dwProcessId)
        attach_error = ctypes.get_last_error() if not attached else 0
        handle = kernel32.CreateFileW(
            "CONIN$",
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        arr = (INPUT_RECORD * len(records))(*records)
        written = wintypes.DWORD(0)
        ok = kernel32.WriteConsoleInputW(handle, arr, len(records), ctypes.byref(written))
        write_error = ctypes.get_last_error() if not ok else 0
        if int(handle) not in (-1, 0):
            kernel32.CloseHandle(handle)
        kernel32.FreeConsole()
        log(
            f"console_input.write attach={int(bool(attached))} attach_error={attach_error} "
            f"handle=0x{int(handle):x} ok={int(bool(ok))} error={write_error} records={written.value}/{len(records)}"
        )
        return bool(attached) and bool(ok) and written.value == len(records)

    def send_text_now(text):
        if queue_console_text(text):
            return
        log("console_input.write failed; falling back to keybd_event")
        for ch in text:
            vk, shift, _unicode_ch = key_info(ch)
            if vk is None:
                log(f"send_key skip char={ch!r}")
                continue
            if shift:
                user32.keybd_event(VK_SHIFT, 0, 0, 0)
                time.sleep(0.005)
            user32.keybd_event(vk, 0, 0, 0)
            time.sleep(0.005)
            user32.keybd_event(vk, 0, KEYEVENTF_KEYUP, 0)
            if shift:
                time.sleep(0.005)
                user32.keybd_event(VK_SHIFT, 0, KEYEVENTF_KEYUP, 0)
            time.sleep(0.01)

    def maybe_skip_savedrip(ctx, trigger_rva):
        ex_ptrs = ctx.Rdi
        ctxptr = read_u64(hprocess, ex_ptrs + 8) if ex_ptrs else None
        if not ctxptr:
            return
        saved_rip = read_u64(hprocess, ctxptr + 0xF8)
        if not saved_rip:
            return
        rax_value = None
        saved_rsp = None
        ret = None
        saved_rva = None
        if image_base <= saved_rip < image_base + 0x200000:
            saved_rva = saved_rip - image_base
        if saved_rva in log_savedrip_rva.get(trigger_rva, set()):
            saved_rsp = read_u64(hprocess, ctxptr + CONTEXT.Rsp.offset)
            ret = read_u64(hprocess, saved_rsp) if saved_rsp else None
            ret_part = f" ret=0x{ret:x}" if ret else " ret=<unreadable>"
            if ret and image_base <= ret < image_base + 0x200000:
                ret_part += f"(+0x{ret - image_base:x})"
            regs = []
            for name in ("Rax", "Rcx", "Rdx", "Rbx", "Rsp", "Rbp", "Rsi", "Rdi", "R8", "R9", "R10", "R11"):
                value = read_u64(hprocess, ctxptr + getattr(CONTEXT, name).offset)
                regs.append(f"{name.lower()}=0x{value or 0:x}")
            log(
                f"savedrip_context trigger=0x{trigger_rva:x} saved_rva=0x{saved_rva:x}"
                f"{ret_part} " + " ".join(regs)
            )
        emulated_label = None
        should_skip = saved_rip in skip_savedrip_abs.get(trigger_rva, set())
        if not should_skip and emulate_clean_debug and saved_rva is not None:
            saved_rcx = read_u64(hprocess, ctxptr + CONTEXT.Rcx.offset)
            saved_rdx = read_u64(hprocess, ctxptr + CONTEXT.Rdx.offset)
            saved_r8 = read_u64(hprocess, ctxptr + CONTEXT.R8.offset)
            saved_r9 = read_u64(hprocess, ctxptr + CONTEXT.R9.offset)
            if saved_rva == 0x94410 and saved_rdx == 0x1E:
                if saved_r8:
                    write_bytes(hprocess, saved_r8, (0).to_bytes(8, "little"))
                rax_value = 0xFFFFFFFFC0000353
                should_skip = True
                emulated_label = "NtQueryInformationProcess.ProcessDebugObjectHandle"
            elif saved_rva == 0x94510 and saved_rcx == 0x23:
                if saved_rdx:
                    write_bytes(hprocess, saved_rdx, b"\x00\x01")
                if saved_r9:
                    write_bytes(hprocess, saved_r9, (2).to_bytes(4, "little"))
                rax_value = 0
                should_skip = True
                emulated_label = "NtQuerySystemInformation.SystemKernelDebuggerInformation"
            elif saved_rva == 0x94510 and saved_rcx == 0x67:
                if saved_rdx:
                    write_bytes(
                        hprocess,
                        saved_rdx,
                        (8).to_bytes(4, "little") + clean_code_integrity_options.to_bytes(4, "little"),
                    )
                if saved_r9:
                    write_bytes(hprocess, saved_r9, (8).to_bytes(4, "little"))
                rax_value = 0
                should_skip = True
                emulated_label = "NtQuerySystemInformation.SystemCodeIntegrityInformation"
            elif saved_rva == 0x94810 and saved_rcx == 0xFFFFFFFFFFFFFFFF and saved_rdx == 0x28:
                rax_value = 0
                should_skip = True
                emulated_label = "NtSetInformationProcess"
            elif saved_rva == 0x94710:
                rax_value = 0xFFFFFFFFC0000008
                should_skip = True
                emulated_label = "NtSetInformationDebugObject"
            elif saved_rva == 0x94690:
                rax_value = 0xFFFFFFFFC0000353
                should_skip = True
                emulated_label = "NtRemoveProcessDebug"
            elif saved_rva == 0x94390 and saved_rcx < 0x10000:
                rax_value = 0xFFFFFFFFC0000008
                should_skip = True
                emulated_label = "NtClose.small_handle"
        if not should_skip and image_base <= saved_rip < image_base + 0x200000:
            rva_skips = skip_savedrip_rva.get(trigger_rva, {})
            if saved_rva in rva_skips:
                should_skip = True
                rax_value = rva_skips[saved_rva]
            else:
                ret_skips = skip_savedrip_rva_ret.get(trigger_rva, {}).get(saved_rva, {})
                if ret_skips:
                    saved_rsp = read_u64(hprocess, ctxptr + 0x98)
                    ret = read_u64(hprocess, saved_rsp) if saved_rsp else None
                    if ret and image_base <= ret < image_base + 0x200000:
                        ret_rva = ret - image_base
                        if ret_rva in ret_skips:
                            should_skip = True
                            rax_value = ret_skips[ret_rva]
        if not should_skip and trigger_rva in skip_savedrip_outside:
            should_skip = not (image_base <= saved_rip < image_base + 0x200000)
        if not should_skip:
            return
        if saved_rsp is None:
            saved_rsp = read_u64(hprocess, ctxptr + 0x98)
        if ret is None:
            ret = read_u64(hprocess, saved_rsp) if saved_rsp else None
        if not ret:
            log(f"skip_savedrip failed trigger=0x{trigger_rva:x} saved_rip=0x{saved_rip:x}")
            return
        if emulated_label:
            log(f"emulate_clean_debug {emulated_label} status=0x{rax_value:x}")
        write_bytes(hprocess, ctxptr + 0xF8, ret.to_bytes(8, "little"))
        write_bytes(hprocess, ctxptr + 0x98, (saved_rsp + 8).to_bytes(8, "little"))
        if rax_value is not None:
            write_bytes(hprocess, ctxptr + 0x78, rax_value.to_bytes(8, "little"))
        log(
            f"skip_savedrip trigger=0x{trigger_rva:x} saved_rip=0x{saved_rip:x} "
            f"ret=0x{ret:x} old_rsp=0x{saved_rsp:x}"
            + (f" rax=0x{rax_value:x}" if rax_value is not None else "")
        )

    def finish():
        if pipe_stdio or pipe_stdin_only:
            if child_stdin_write:
                kernel32.CloseHandle(child_stdin_write)
            if pipe_stdio:
                if stdout_thread is not None:
                    stdout_thread.join(1.0)
                if child_stdout_read:
                    kernel32.CloseHandle(child_stdout_read)
                if stdout_chunks:
                    text = b"".join(stdout_chunks).decode("utf-8", errors="replace")
                    log(f"stdout.full: {text!r}")
        log_file.close()
        print(str(log_path.resolve()))

    while True:
        check(kernel32.WaitForDebugEvent(ctypes.byref(event), INFINITE), "WaitForDebugEvent")
        code = event.dwDebugEventCode
        status = DBG_CONTINUE

        if code == 3:  # CREATE_PROCESS_DEBUG_EVENT
            info = event.u.CreateProcessInfo
            image_base = int(info.lpBaseOfImage)
            hprocess = info.hProcess
            log(f"create pid={event.dwProcessId} base=0x{image_base:x}")
            for rva, name in bp_rvas.items():
                addr = image_base + rva
                old = read_byte(hprocess, addr)
                write_byte(hprocess, addr, 0xCC)
                breakpoints[addr] = (old, name, rva)
                log(f"bp {name} addr=0x{addr:x} old=0x{old:02x}")
            if hw_bp_rvas or watch_rvas:
                hthread, ctx = get_context(event.dwThreadId)
                install_hw_breakpoints(log, ctx, image_base, hw_bp_rvas + watch_rvas, hw_breakpoints, "initial")
                set_context(hthread, ctx)

        elif code == 1:  # EXCEPTION_DEBUG_EVENT
            ex = event.u.Exception
            ex_code = ex.ExceptionRecord.ExceptionCode
            ex_addr = int(ex.ExceptionRecord.ExceptionAddress or 0)
            if ex_code == EXCEPTION_SINGLE_STEP and image_base is not None:
                hthread, ctx = get_context(event.dwThreadId)
                match = hw_breakpoints.get(ctx.Rip) or hw_breakpoints.get(ex_addr)
                if not match:
                    for slot in range(4):
                        if ctx.Dr6 & (1 << slot):
                            match = hw_breakpoints.get(("slot", slot))
                            if match:
                                break
                if match:
                    slot, name, rva, kind, size, watch_addr = match
                    dr6 = ctx.Dr6
                    ctx.Dr7 &= ~(1 << (slot * 2))
                    ctx.Dr6 = 0
                    set_context(hthread, ctx)
                    if kind == HW_KIND_EXEC:
                        log(f"hit {name} rva=0x{rva:x} addr=0x{ctx.Rip:x}")
                    else:
                        current_rva = ctx.Rip - image_base if image_base <= ctx.Rip < image_base + 0x200000 else None
                        current_part = f" rip_rva=0x{current_rva:x}" if current_rva is not None else ""
                        watched = read_bytes(hprocess, watch_addr, size)
                        watched_part = f" value={watched.hex()}" if watched is not None else " value=<unreadable>"
                        log(
                            f"hit {name} watch_rva=0x{rva:x} watch_addr=0x{watch_addr:x}"
                            f"{current_part} rip=0x{ctx.Rip:x} dr6=0x{dr6:x}{watched_part}"
                        )
                    log(fmt_regs(ctx, image_base))
                    log_target_context(log, hprocess, ctx, rva, image_base)
                    if rva in probe_rvas:
                        log_probe_context(log, hprocess, ctx, rva, image_base, compact_probe)
                    apply_mem_logs(log, hprocess, image_base, rva, mem_logs)
                    apply_alloc_lists(log, hprocess, image_base, rva, alloc_list_actions)
                    apply_alloc_score_lists(log, hprocess, image_base, rva, alloc_score_list_actions)
                    apply_alloc_event_result_lists(
                        log, hprocess, image_base, rva, alloc_event_result_list_actions
                    )
                    apply_image_ptr_writes(log, hprocess, image_base, rva, image_ptr_writes)
                    apply_reg_mem_writes(
                        log,
                        hprocess,
                        ctx,
                        rva,
                        reg_mem_writes,
                        reg_mem_writes_by_hit,
                        reg_mem_write_hit_counts,
                    )
                    apply_mem_writes(log, hprocess, image_base, rva, mem_writes)
                    if apply_reg_copies(log, ctx, rva, reg_copies):
                        set_context(hthread, ctx)
                    if apply_image_reg_sets(log, ctx, image_base, rva, image_reg_sets):
                        set_context(hthread, ctx)
                    if apply_reg_add_sets(log, ctx, rva, reg_add_sets):
                        set_context(hthread, ctx)
                    if apply_reg_sets(log, ctx, rva, reg_sets):
                        set_context(hthread, ctx)
                    if rva in skip_ret_rvas:
                        ret_bytes = read_bytes(hprocess, ctx.Rsp, 8)
                        if not ret_bytes:
                            log(f"skip_ret failed at rva=0x{rva:x}")
                        else:
                            ret = int.from_bytes(ret_bytes, "little")
                            log(f"skip_ret rva=0x{rva:x} ret=0x{ret:x} old_rsp=0x{ctx.Rsp:x}")
                            ctx.Rip = ret
                            ctx.Rsp += 8
                            set_context(hthread, ctx)
                    if rva in late_hw_breakpoints:
                        install_hw_breakpoints(log, ctx, image_base, late_hw_breakpoints[rva], hw_breakpoints, f"after_{rva:x}")
                        set_context(hthread, ctx)
                    if rva in late_watchpoints:
                        install_hw_breakpoints(log, ctx, image_base, late_watchpoints[rva], hw_breakpoints, f"after_{rva:x}")
                        set_context(hthread, ctx)
                    if rva in late_breakpoints:
                        for target_rva in late_breakpoints[rva]:
                            target_addr = image_base + target_rva
                            if target_addr in breakpoints:
                                continue
                            saved = read_byte(hprocess, target_addr)
                            write_byte(hprocess, target_addr, 0xCC)
                            breakpoints[target_addr] = (saved, f"late_bp_{target_rva:x}_after_{rva:x}", target_rva)
                            log(f"late_bp rva=0x{target_rva:x} addr=0x{target_addr:x} old=0x{saved:02x}")
                    if rva in redirects:
                        dst = image_base + redirects[rva]
                        log(f"redirect rva=0x{rva:x} -> rva=0x{redirects[rva]:x} addr=0x{dst:x}")
                        ctx.Rip = dst
                        set_context(hthread, ctx)
                    if rva in detach_after:
                        log(f"detach_after rva=0x{rva:x}")
                        for addr, (saved, saved_name, saved_rva) in list(breakpoints.items()):
                            write_byte(hprocess, addr, saved)
                            log(f"restore bp before detach {saved_name} rva=0x{saved_rva:x}")
                            breakpoints.pop(addr, None)
                        kernel32.ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)
                        check(kernel32.DebugActiveProcessStop(event.dwProcessId), "DebugActiveProcessStop")
                        wait = kernel32.WaitForSingleObject(pi.hProcess, 10000)
                        if wait == WAIT_TIMEOUT:
                            log("detached process still running after 10000ms")
                        else:
                            code_out = wintypes.DWORD()
                            check(kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(code_out)), "GetExitCodeProcess")
                            log(f"detached process exit code={code_out.value} signed={ctypes.c_int32(code_out.value).value}")
                        finish()
                        return
                    seen += 1
                    if seen >= 12:
                        log("seen limit reached")
                    status = DBG_CONTINUE
                elif event.dwThreadId in active_steps:
                    state = active_steps[event.dwThreadId]
                    current_rva = ctx.Rip - image_base if image_base <= ctx.Rip < image_base + 0x200000 else None
                    rva_part = f" rva=0x{current_rva:x}" if current_rva is not None else ""
                    log(
                        f"step_trace start=0x{state['start_rva']:x} remaining={state['remaining']} "
                        f"rip=0x{ctx.Rip:x}{rva_part}"
                    )
                    log(fmt_regs(ctx, image_base))
                    code_bytes = read_bytes(hprocess, ctx.Rip, 16)
                    log(f"step_trace.bytes: {fmt_bytes(code_bytes)}")
                    state["remaining"] -= 1
                    if state["remaining"] > 0:
                        ctx.EFlags |= 0x100
                        set_context(hthread, ctx)
                    else:
                        ctx.EFlags &= ~0x100
                        set_context(hthread, ctx)
                        active_steps.pop(event.dwThreadId, None)
                    status = DBG_CONTINUE
                else:
                    log(f"single_step other addr=0x{ex_addr:x} rip=0x{ctx.Rip:x}")
            elif ex_code == EXCEPTION_BREAKPOINT and image_base is not None:
                if ex_addr in breakpoints:
                    bp_addr = ex_addr
                else:
                    bp_addr = ex_addr - 1
                if bp_addr in breakpoints:
                    old, name, rva = breakpoints.pop(bp_addr)
                    savedrip_rearm_targets = savedrip_bp_targets.pop(bp_addr, [])
                    api_return_info = api_return_probes.pop(bp_addr, None)
                    if savedrip_rearm_targets and rva in stop_savedrip_at:
                        log(f"stop_savedrip_at rva=0x{rva:x}")
                        savedrip_rearm_targets = []
                    write_byte(hprocess, bp_addr, old)
                    hthread, ctx = get_context(event.dwThreadId)
                    ctx.Rip = bp_addr
                    if api_return_info:
                        label, args, call_addr, call_old, call_rva, dump_args, rearm_call = api_return_info
                        log_api_return(log, hprocess, ctx, label, args, dump_args)
                        if rearm_call and call_addr not in breakpoints:
                            write_byte(hprocess, call_addr, 0xCC)
                            breakpoints[call_addr] = (call_old, f"api_call_{label}_{call_rva:x}", call_rva)
                    if rva in patch_r8_to_rdx:
                        log(f"patch r8 <- rdx at rva=0x{rva:x}: old_r8=0x{ctx.R8:x} new_r8=0x{ctx.Rdx:x}")
                        ctx.R8 = ctx.Rdx
                    if rva in patch_footer_key:
                        begin = read_u64(hprocess, ctx.Rcx)
                        end = read_u64(hprocess, ctx.Rcx + 8)
                        if begin is None or end is None or end - begin < 0x60:
                            log(f"patch footer key failed at rva=0x{rva:x}")
                        else:
                            footer = read_bytes(hprocess, end - 0x20, 0x20)
                            write_bytes(hprocess, begin, footer)
                            log(f"patch source[0:32] <- source[-32:] at rva=0x{rva:x} begin=0x{begin:x} end=0x{end:x}")
                            log(f"patch r8 <- rdx at rva=0x{rva:x}: old_r8=0x{ctx.R8:x} new_r8=0x{ctx.Rdx:x}")
                            ctx.R8 = ctx.Rdx
                    if rva in protect_rvas:
                        old_protect = wintypes.DWORD()
                        target = image_base + 0x1000
                        size = 0x140000
                        check(
                            kernel32.VirtualProtectEx(
                                hprocess,
                                ctypes.c_void_p(target),
                                size,
                                0x40,  # PAGE_EXECUTE_READWRITE
                                ctypes.byref(old_protect),
                            ),
                            "VirtualProtectEx",
                        )
                        log(f"protect text target=0x{target:x} size=0x{size:x} old=0x{old_protect.value:x}")
                        for target_rva in payload_breakpoints:
                            # The stage-two patcher body is stored at payload+0xb before being copied to RVA 0x8bea0.
                            payload_off = 0x0B + (target_rva - 0x8BEA0)
                            if payload_off < 0:
                                log(f"payload_bp unsupported target rva=0x{target_rva:x}")
                                continue
                            payload_byte = read_byte(hprocess, ctx.Rdx + payload_off)
                            write_byte(hprocess, ctx.Rdx + payload_off, 0xCC)
                            bp_addr = image_base + target_rva
                            breakpoints[bp_addr] = (payload_byte, f"payload_bp_{target_rva:x}", target_rva)
                            log(
                                f"payload_bp rva=0x{target_rva:x} payload=0x{ctx.Rdx + payload_off:x} "
                                f"old=0x{payload_byte:02x}"
                            )
                    if rva in skip_ret_rvas:
                        ret_bytes = read_bytes(hprocess, ctx.Rsp, 8)
                        if not ret_bytes:
                            log(f"skip_ret failed at rva=0x{rva:x}")
                        else:
                            ret = int.from_bytes(ret_bytes, "little")
                            log(f"skip_ret rva=0x{rva:x} ret=0x{ret:x} old_rsp=0x{ctx.Rsp:x}")
                            ctx.Rip = ret
                            ctx.Rsp += 8
                    if rva in redirects:
                        dst = image_base + redirects[rva]
                        log(f"redirect rva=0x{rva:x} -> rva=0x{redirects[rva]:x} addr=0x{dst:x}")
                        ctx.Rip = dst
                    if rva in api_trace_rvas:
                        label = api_trace_rvas[rva]
                        trace_call_counts[label] = trace_call_counts.get(label, 0) + 1
                        call_limit = trace_call_limits.get(label)
                        rearm_call = call_limit is None or trace_call_counts[label] < call_limit
                        dump_args = label in mem_trace_labels
                        log_api_call(log, hprocess, ctx, rva, label, dump_args)
                        ret_addr = bp_addr + guess_instruction_len(hprocess, bp_addr)
                        if ret_addr not in breakpoints:
                            ret_old = read_byte(hprocess, ret_addr)
                            write_byte(hprocess, ret_addr, 0xCC)
                            ret_rva = ret_addr - image_base
                            breakpoints[ret_addr] = (ret_old, f"api_ret_{label}_{rva:x}", ret_rva)
                            api_return_probes[ret_addr] = (
                                label,
                                (ctx.Rcx, ctx.Rdx, ctx.R8, ctx.R9),
                                bp_addr,
                                old,
                                rva,
                                dump_args,
                                rearm_call,
                            )
                            log(f"api.ret_bp {label} rva=0x{ret_rva:x} addr=0x{ret_addr:x}")
                    if rva in func_trace_rvas:
                        label = func_trace_rvas[rva]
                        trace_call_counts[label] = trace_call_counts.get(label, 0) + 1
                        call_limit = trace_call_limits.get(label)
                        rearm_call = call_limit is None or trace_call_counts[label] < call_limit
                        dump_args = label in mem_trace_labels
                        log_api_call(log, hprocess, ctx, rva, label, dump_args)
                        ret_bytes = read_bytes(hprocess, ctx.Rsp, 8)
                        ret_addr = int.from_bytes(ret_bytes, "little") if ret_bytes else 0
                        if ret_addr and image_base <= ret_addr < image_base + 0x200000 and ret_addr not in breakpoints:
                            ret_old = read_byte(hprocess, ret_addr)
                            write_byte(hprocess, ret_addr, 0xCC)
                            ret_rva = ret_addr - image_base
                            breakpoints[ret_addr] = (ret_old, f"func_ret_{label}_{rva:x}", ret_rva)
                            api_return_probes[ret_addr] = (
                                label,
                                (ctx.Rcx, ctx.Rdx, ctx.R8, ctx.R9),
                                bp_addr,
                                old,
                                rva,
                                dump_args,
                                rearm_call,
                            )
                            log(f"func.ret_bp {label} rva=0x{ret_rva:x} addr=0x{ret_addr:x}")
                    if rva in probe_rvas:
                        log_probe_context(log, hprocess, ctx, rva, image_base, compact_probe)
                    apply_mem_logs(log, hprocess, image_base, rva, mem_logs)
                    apply_alloc_lists(log, hprocess, image_base, rva, alloc_list_actions)
                    apply_alloc_score_lists(log, hprocess, image_base, rva, alloc_score_list_actions)
                    apply_alloc_event_result_lists(
                        log, hprocess, image_base, rva, alloc_event_result_list_actions
                    )
                    apply_image_ptr_writes(log, hprocess, image_base, rva, image_ptr_writes)
                    apply_reg_mem_writes(
                        log,
                        hprocess,
                        ctx,
                        rva,
                        reg_mem_writes,
                        reg_mem_writes_by_hit,
                        reg_mem_write_hit_counts,
                    )
                    apply_mem_writes(log, hprocess, image_base, rva, mem_writes)
                    if apply_reg_copies(log, ctx, rva, reg_copies):
                        pass
                    if apply_image_reg_sets(log, ctx, image_base, rva, image_reg_sets):
                        pass
                    if apply_reg_add_sets(log, ctx, rva, reg_add_sets):
                        pass
                    if apply_reg_sets(log, ctx, rva, reg_sets):
                        pass
                    if rva in step_requests:
                        count = step_requests[rva]
                        if count > 0:
                            active_steps[event.dwThreadId] = {
                                "start_rva": rva,
                                "remaining": count,
                            }
                            ctx.EFlags |= 0x100
                            log(f"step_at start rva=0x{rva:x} count={count}")
                    if rva in send_keys_at and rva not in sent_keys_at:
                        sent_keys_at.add(rva)
                        log(f"send_keys_at rva=0x{rva:x} len={len(send_keys_at[rva])}")
                        send_text_now(send_keys_at[rva])
                    if rva in send_keys_at_hits:
                        send_key_hit_counts[rva] = send_key_hit_counts.get(rva, 0) + 1
                        for target_hit_count, text in send_keys_at_hits[rva]:
                            hit_key = (rva, target_hit_count)
                            if send_key_hit_counts[rva] != target_hit_count or hit_key in sent_keys_at_hits:
                                continue
                            sent_keys_at_hits.add(hit_key)
                            log(
                                f"send_keys_at_hit rva=0x{rva:x} hit={target_hit_count} len={len(text)}"
                            )
                            send_text_now(text)
                    if rva in late_hw_breakpoints:
                        install_hw_breakpoints(log, ctx, image_base, late_hw_breakpoints[rva], hw_breakpoints, f"after_{rva:x}")
                    if rva in late_watchpoints:
                        install_hw_breakpoints(log, ctx, image_base, late_watchpoints[rva], hw_breakpoints, f"after_{rva:x}")
                    set_context(hthread, ctx)
                    if savedrip_rearm_targets:
                        install_software_breakpoints(savedrip_rearm_targets, f"after_savedrip_{rva:x}")
                    if rva in late_breakpoints:
                        install_software_breakpoints(late_breakpoints[rva], f"after_{rva:x}")
                    if rva in skip_savedrip_abs or rva in skip_savedrip_outside:
                        maybe_skip_savedrip(ctx, rva)
                    if rva in savedrip_bp_triggers:
                        install_savedrip_breakpoint(ctx, rva)
                    quiet_bp = quiet_savedrip and (name.startswith("savedrip_bp_") or rva == 0x865DE)
                    if not quiet_bp:
                        log(f"hit {name} rva=0x{rva:x} addr=0x{bp_addr:x}")
                        log(fmt_regs(ctx, image_base))
                        log_target_context(log, hprocess, ctx, rva, image_base)
                    seen += 1
                    if seen >= 12 and not quiet_bp:
                        log("seen limit reached")
                    if rva in detach_after:
                        log(f"detach_after rva=0x{rva:x}")
                        for addr, (saved, saved_name, saved_rva) in list(breakpoints.items()):
                            write_byte(hprocess, addr, saved)
                            log(f"restore bp before detach {saved_name} rva=0x{saved_rva:x}")
                            breakpoints.pop(addr, None)
                        kernel32.ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)
                        check(kernel32.DebugActiveProcessStop(event.dwProcessId), "DebugActiveProcessStop")
                        wait = kernel32.WaitForSingleObject(pi.hProcess, 10000)
                        if wait == WAIT_TIMEOUT:
                            log("detached process still running after 10000ms")
                        else:
                            code_out = wintypes.DWORD()
                            check(kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(code_out)), "GetExitCodeProcess")
                            log(f"detached process exit code={code_out.value} signed={ctypes.c_int32(code_out.value).value}")
                        finish()
                        return
                else:
                    log(f"breakpoint other addr=0x{ex_addr:x}")
            else:
                if (
                    quiet_illegal
                    and ex.dwFirstChance
                    and ex_code in (EXCEPTION_ILLEGAL_INSTRUCTION, EXCEPTION_PRIV_INSTRUCTION)
                ):
                    status = DBG_EXCEPTION_NOT_HANDLED
                    kernel32.ContinueDebugEvent(event.dwProcessId, event.dwThreadId, status)
                    continue
                log(f"exception code=0x{ex_code:x} addr=0x{ex_addr:x} first={ex.dwFirstChance}")
                if ex.ExceptionRecord.NumberParameters:
                    params = [
                        f"0x{ex.ExceptionRecord.ExceptionInformation[i]:x}"
                        for i in range(min(ex.ExceptionRecord.NumberParameters, 15))
                    ]
                    log(f"exception params: {' '.join(params)}")
                try:
                    hthread, ctx = get_context(event.dwThreadId)
                    log(fmt_regs(ctx, image_base))
                    code_bytes = read_bytes(hprocess, ctx.Rip, 32)
                    log(f"exception.rip.bytes: {fmt_bytes(code_bytes)}")
                    stack = read_bytes(hprocess, ctx.Rsp, 0x60)
                    if stack:
                        for off in range(0, len(stack), 8):
                            val = int.from_bytes(stack[off : off + 8], "little")
                            log(f"exception.stack+0x{off:x}=0x{val:x}")
                    if (
                        auto_skip_illegal
                        and ex.dwFirstChance
                        and ex_code in (EXCEPTION_ILLEGAL_INSTRUCTION, EXCEPTION_PRIV_INSTRUCTION)
                    ):
                        ret_bytes = read_bytes(hprocess, ctx.Rsp, 8)
                        if ret_bytes:
                            ret = int.from_bytes(ret_bytes, "little")
                            if image_base <= ret < image_base + 0x200000:
                                log(f"auto_skip_illegal ret=0x{ret:x} old_rsp=0x{ctx.Rsp:x}")
                                ctx.Rip = ret
                                ctx.Rsp += 8
                                set_context(hthread, ctx)
                                status = DBG_CONTINUE
                                kernel32.ContinueDebugEvent(event.dwProcessId, event.dwThreadId, status)
                                continue
                except Exception as err:
                    log(f"context unavailable: {err}")
                if ex.dwFirstChance == 0:
                    break
                status = DBG_EXCEPTION_NOT_HANDLED if ex.dwFirstChance else DBG_CONTINUE

        elif code == 5:  # EXIT_PROCESS_DEBUG_EVENT
            exit_code = event.u.ExitProcess.dwExitCode
            log(f"exit code={exit_code} signed={ctypes.c_int32(exit_code).value}")
            break

        kernel32.ContinueDebugEvent(event.dwProcessId, event.dwThreadId, status)

    finish()


if __name__ == "__main__":
    main()
