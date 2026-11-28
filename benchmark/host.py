"""Host RAM details captured outside the timing loop."""

import ctypes
import sys
from struct import unpack_from


MEMORY_TYPES = {
    0x12: "DDR", 0x13: "DDR2", 0x18: "DDR3", 0x1A: "DDR4",
    0x1B: "LPDDR", 0x1C: "LPDDR2", 0x1D: "LPDDR3", 0x1E: "LPDDR4",
    0x22: "DDR5", 0x23: "LPDDR5",
}


def windows_memory():
    kernel = ctypes.WinDLL("kernel32")
    read_table = kernel.GetSystemFirmwareTable
    source = int.from_bytes(b"RSMB", "big")
    size = read_table(source, 0, None, 0)
    if size < 8:
        return None, set(), set()
    buffer = ctypes.create_string_buffer(size)
    if read_table(source, 0, buffer, size) != size:
        return None, set(), set()

    installed_kib = ctypes.c_ulonglong()
    if not kernel.GetPhysicallyInstalledSystemMemory(ctypes.byref(installed_kib)):
        installed_kib.value = 0

    # RawSMBIOSData starts with an eight-byte header before the SMBIOS records.
    table = buffer.raw
    offset = 8
    types, speeds = set(), set()
    while offset + 4 <= len(table):
        kind, length = table[offset:offset + 2]
        end = offset + length
        if kind == 127 or length < 4 or end > len(table):
            break
        if kind == 17 and length >= 0x13 and unpack_from("<H", table, offset + 0x0C)[0]:
            types.add(MEMORY_TYPES.get(table[offset + 0x12]))
            speed = unpack_from("<H", table, offset + 0x20)[0] if length >= 0x22 else 0
            if speed == 0xFFFF:
                speed = unpack_from("<I", table, offset + 0x58)[0] if length >= 0x5C else 0
            speeds.add(speed)
        terminator = table.find(b"\0\0", end)
        if terminator < 0:
            break
        offset = terminator + 2
    return installed_kib.value * 1024, types, speeds


def memory_description(visible_bytes):
    installed, types, speeds = windows_memory() if sys.platform == "win32" else (None, set(), set())
    capacity = f"{(installed or visible_bytes) / (1 << 30):.3g} GiB"
    details = [f"{capacity} {'installed' if installed else 'OS-visible'}"]
    details.append(" / ".join(sorted(types)) if types and None not in types else "RAM type unavailable")
    if speeds and 0 not in speeds:
        details.append(f"{' / '.join(map(str, sorted(speeds)))} MT/s configured")
    return " · ".join(details)
