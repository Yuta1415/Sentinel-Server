"""Real resource metrics of this PC for the Server overview page (psutil + standard library).

Everything is read when the page asks (it polls every few seconds while open). Nothing is stored, and
nothing runs in the background. Network throughput is the difference between two reads, so the very
first read after Sentinel starts has no rates yet (shown as "measuring").
Interface names and the CPU name come from the OS and are shown as plain text.
"""

import platform
import socket
import sys
import threading
import time
from dataclasses import asdict, dataclass
from functools import lru_cache
from ipaddress import IPv4Address

import psutil

_lock = threading.Lock()
_last_net: dict[str, tuple[float, int, int]] = {}  # interface -> (monotonic time, bytes received, bytes sent)
_last_cpu: list[float] = [0.0, 0.0]  # [monotonic time of the reading, percent]
CPU_MIN_INTERVAL = 1.0  # seconds; shorter intervals give meaningless CPU percentages


@dataclass
class DiskInfo:
    mountpoint: str
    filesystem: str
    total: int
    used: int
    free: int
    percent: float
    removable: bool


@dataclass
class InterfaceInfo:
    name: str
    ipv4: list[str]
    speed_mbps: int | None
    bytes_received: int
    bytes_sent: int
    receive_rate: float | None  # bytes per second since the previous read; None on the first read
    send_rate: float | None


@lru_cache(maxsize=1)
def cpu_model() -> str:
    """The marketing name of the CPU, e.g. 'Intel(R) Core(TM) i5-14500HX'."""
    if sys.platform == "win32":
        try:
            import winreg

            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
            with key:
                return str(winreg.QueryValueEx(key, "ProcessorNameString")[0]).strip()[:120]
        except OSError:
            pass
    return (platform.processor() or "Unknown CPU")[:120]


def os_name() -> str:
    # platform.release() reports "11" on Windows 11 with Python 3.12.
    edition = platform.win32_edition() if sys.platform == "win32" else ""
    return " ".join(part for part in (platform.system(), platform.release(), edition) if part)[:120]


def start_cpu_measurement() -> None:
    """psutil reports CPU usage since its previous call; call once at startup so the first page load is real."""
    psutil.cpu_percent(interval=None)
    _last_cpu[:] = [0.0, 0.0]


def cpu_percent() -> float:
    """CPU usage since the previous reading. Readings less than a second apart (two pages open, or the
    Home page right after the Server page) would measure a few milliseconds, so the last value is reused."""
    now = time.monotonic()
    with _lock:
        if _last_cpu[0] == 0.0 or now - _last_cpu[0] >= CPU_MIN_INTERVAL:
            _last_cpu[:] = [now, psutil.cpu_percent(interval=None)]
        return _last_cpu[1]


def disks() -> list[DiskInfo]:
    result = []
    for part in psutil.disk_partitions(all=False):
        if "cdrom" in part.opts or not part.fstype:
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except OSError:  # drive not ready (card reader without a card, disconnected network drive)
            continue
        result.append(DiskInfo(part.mountpoint, part.fstype, usage.total, usage.used, usage.free, usage.percent,
                               "removable" in part.opts))
    return result


def interfaces() -> list[InterfaceInfo]:
    """Connected adapters with an IPv4 address (loopback and disconnected adapters left out)."""
    stats = psutil.net_if_stats()
    counters = psutil.net_io_counters(pernic=True)
    now = time.monotonic()
    result = []
    with _lock:
        for name, addresses in psutil.net_if_addrs().items():
            stat = stats.get(name)
            ipv4 = [a.address for a in addresses if a.family == socket.AF_INET]
            if stat is None or not stat.isup or not ipv4 or all(IPv4Address(ip).is_loopback for ip in ipv4):
                continue
            io = counters.get(name)
            received, sent = (io.bytes_recv, io.bytes_sent) if io else (0, 0)
            receive_rate = send_rate = None
            previous = _last_net.get(name)
            if previous and now - previous[0] > 0.2 and received >= previous[1] and sent >= previous[2]:
                seconds = now - previous[0]
                receive_rate = (received - previous[1]) / seconds
                send_rate = (sent - previous[2]) / seconds
            _last_net[name] = (now, received, sent)
            result.append(InterfaceInfo(name[:100], ipv4, stat.speed or None, received, sent, receive_rate, send_rate))
    return result


def main_ip(adapters: list[InterfaceInfo]) -> str | None:
    """This PC's address on its main network: the private, non-link-local IPv4 of the adapter with the most
    traffic. ponytail: traffic heuristic; read the default route if virtual adapters ever win."""
    best = None
    for adapter in adapters:
        for ip in adapter.ipv4:
            address = IPv4Address(ip)
            if address.is_private and not address.is_link_local and not address.is_loopback:
                traffic = adapter.bytes_received + adapter.bytes_sent
                if best is None or traffic > best[0]:
                    best = (traffic, ip)
    return best[1] if best else None


def snapshot() -> dict:
    """One read of everything the Server overview shows."""
    memory = psutil.virtual_memory()
    adapters = interfaces()
    return {
        "hostname": socket.gethostname()[:100],
        "os": os_name(),
        "cpu_model": cpu_model(),
        "cpu_cores": psutil.cpu_count(logical=False),
        "cpu_threads": psutil.cpu_count(),
        "cpu_percent": cpu_percent(),
        "memory_total": memory.total,
        "memory_used": memory.used,
        "memory_available": memory.available,
        "memory_percent": memory.percent,
        "disks": [asdict(d) for d in disks()],
        "interfaces": [asdict(a) for a in adapters],
        "local_ip": main_ip(adapters),
        "boot_time": psutil.boot_time(),
    }
