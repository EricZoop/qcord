"""OS cycle counts and optional hardware PMU collection."""

import ctypes
import os
import platform
import re
import shutil
import struct
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory


EVENTS = {"cycles": 0, "instructions": 1, "cache_references": 2, "cache_misses": 3,
          "branches": 4, "branch_misses": 5}


class WindowsCycles:
    """Query the Node worker process, including its helper threads."""

    def __init__(self, pid):
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = (ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong)
        kernel.OpenProcess.restype = ctypes.c_void_p
        kernel.QueryProcessCycleTime.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint64))
        kernel.QueryProcessCycleTime.restype = ctypes.c_int
        kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
        self.kernel = kernel
        self.handle = kernel.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())

    def read(self):
        value = ctypes.c_uint64()
        if not self.kernel.QueryProcessCycleTime(self.handle, ctypes.byref(value)):
            raise ctypes.WinError(ctypes.get_last_error())
        return value.value

    def close(self):
        self.kernel.CloseHandle(self.handle)


class LinuxPmu:
    """Count Linux hardware events on the Node main thread in user mode."""

    def __init__(self, pid):
        self.fds = {}
        self.errors = {}
        syscall_number = {"x86_64": 298, "aarch64": 241}.get(platform.machine().lower())
        if syscall_number is None:
            raise OSError("perf_event_open is only configured for Linux x86-64 and AArch64")
        syscall = ctypes.CDLL(None, use_errno=True).syscall
        syscall.restype = ctypes.c_long
        for name, event in EVENTS.items():
            # perf_event_attr v0: hardware type, enabled/running read times,
            # disabled initially, excluding kernel and hypervisor events.
            attr = struct.pack("=IIQQQQQIIQ", 0, 64, event, 0, 0, 3, 1 | (1 << 5) | (1 << 6), 0, 0, 0)
            fd = syscall(syscall_number, ctypes.c_char_p(attr), pid, -1, -1, 8)
            if fd < 0:
                self.errors[name] = os.strerror(ctypes.get_errno())
            else:
                self.fds[name] = fd

    def start(self):
        from fcntl import ioctl

        for fd in self.fds.values():
            ioctl(fd, 0x2400)  # PERF_EVENT_IOC_ENABLE

    def stop(self):
        from fcntl import ioctl

        for fd in self.fds.values():
            ioctl(fd, 0x2401)  # PERF_EVENT_IOC_DISABLE
        values = {}
        for name, fd in self.fds.items():
            data = os.read(fd, 24)
            if len(data) != 24:
                self.errors[name] = "counter read failed"
                continue
            count, enabled, running = struct.unpack("=QQQ", data)
            if not running or not enabled:
                self.errors[name] = "counter was not scheduled"
                continue
            values[f"pmu_{name}"] = round(count * enabled / running)
            values[f"pmu_{name}_running_pct"] = round(100 * running / enabled, 2)
        return values

    @property
    def note(self):
        return "; ".join(f"{name}: {reason}" for name, reason in self.errors.items())

    def close(self):
        for fd in self.fds.values():
            os.close(fd)


class WindowsPmu:
    """Record an opt-in, sampled Windows hardware-counter ETL for WPA."""

    def __init__(self, path: Path):
        self.path = path
        self.status = "unavailable"
        self.note = ""
        self.events = []
        self.instance = f"QcordBenchmark{os.getpid()}"
        self.started = False

    def command(self, args, *, instance=True):
        if instance:
            args = [*args, "-instancename", self.instance]
        return subprocess.run(["wpr.exe", *args], capture_output=True, text=True, errors="replace", timeout=120)

    def start(self):
        if not shutil.which("wpr.exe"):
            self.note = "Windows Performance Recorder not found"
            return
        sources = self.command(["-pmcsources"], instance=False)
        if sources.returncode:
            self.note = (sources.stderr or sources.stdout).strip()
            return
        available = dict(re.findall(r"^\s*\d+\s+(\S+)\s+(\d+)\s+\d+\s+\d+", sources.stdout, re.MULTILINE))
        alternatives = (("UnhaltedCoreCyclesFixed", "UnhaltedCoreCycles", "TotalCycles"),
                        ("InstructionsRetiredFixed", "InstructionRetired"), ("CacheMisses", "LLCMisses"),
                        ("BranchInstructions", "BranchInstructionRetired"), ("BranchMispredictions", "BranchMispredictsRetired"))
        self.events = [next((name for name in names if name in available), None) for names in alternatives]
        self.events = [name for name in self.events if name]
        if not self.events:
            self.note = "WPR reported none of the requested hardware sources"
            return
        if not ctypes.windll.shell32.IsUserAnAdmin():
            self.note = "WPR hardware sampling requires an elevated Windows session"
            return
        samples = "".join(f'<SampledCounter Value="{name}" Interval="{available[name]}"/>' for name in self.events)
        profile = f"""<?xml version="1.0" encoding="utf-8"?>
<WindowsPerformanceRecorder Version="1.0" Author="Qcord"><Profiles>
  <SystemCollector Id="KernelCollector" Name="Qcord PMU"><BufferSize Value="256"/><Buffers Value="64"/></SystemCollector>
  <SystemProvider Id="KernelProvider"><Keywords><Keyword Value="ProcessThread"/><Keyword Value="Loader"/><Keyword Value="PmcProfile"/></Keywords></SystemProvider>
  <HardwareCounter Id="Hardware"><SampledCounters>{samples}</SampledCounters></HardwareCounter>
  <Profile Id="QcordPmu.Light.File" Name="QcordPmu" Description="Sample Qcord workload hardware events" DetailLevel="Light" LoggingMode="File">
    <Collectors><SystemCollectorId Value="KernelCollector"><SystemProviderId Value="KernelProvider"/><HardwareCounterId Value="Hardware"/></SystemCollectorId></Collectors>
  </Profile>
</Profiles></WindowsPerformanceRecorder>"""
        with TemporaryDirectory(prefix="qcord-pmu-") as temporary:
            definition = Path(temporary) / "qcord.wprp"
            definition.write_text(profile, encoding="utf-8")
            result = self.command(["-start", f"{definition}!QcordPmu.Light", "-filemode"])
        if result.returncode:
            self.note = (result.stderr or result.stdout).strip()
        else:
            self.started = True
            self.status = "recording"

    def stop(self):
        if not self.started:
            return
        try:
            result = self.command(["-stop", str(self.path)])
            if not result.returncode and self.path.is_file():
                self.status = "sampled_etl"
                self.note = "Filter the ETL by worker PID and counter_start_utc/counter_end_utc"
                return
            self.note = (result.stderr or result.stdout).strip()
        finally:
            self.started = False
            if self.status != "sampled_etl":
                self.status = "unavailable"
                self.command(["-cancel"])
