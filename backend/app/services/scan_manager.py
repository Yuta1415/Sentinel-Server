"""Start and supervise scans: one at a time, with a cooldown, in a background thread.

Lifecycle of a scan row: running -> done (results recorded) or failed (safe error message).
Optional port discovery (ENABLE_PORT_DISCOVERY=true) shares the same lock and cooldown: only one Nmap
run of either kind at a time.
- One scan at a time: a process-wide lock plus "is a scan thread alive?".
- Cooldown: measured from the start time of the newest scan in the database, so it survives restarts.
- Stale recovery: at startup, scans left queued/running by a previous run are marked failed.
- Shutdown: the running Nmap process is killed and the scan is marked failed.
"""

import logging
import math
import threading
from datetime import datetime, timedelta
from ipaddress import IPv4Network

from sqlalchemy.engine import Engine
from sqlmodel import Session, select

from app.database.engine import use_write_lock, utcnow
from app.database.models import Device, Observation, OpenPort, PortScan, Scan, ScanStatus
from app.scanner import mock, runner
from app.scanner.runner import ScanError, run_discovery, run_port_scan
from app.scanner.subnet import InvalidNetworkError, detect_interfaces, select_network
from app.services.scan_recorder import record_scan_results

logger = logging.getLogger(__name__)

INTERRUPTED = "Interrupted: the application stopped before the scan finished."
UNEXPECTED = "The scan failed unexpectedly. See the server log for details."


class ScanBusyError(Exception):
    """Another scan is running (HTTP 409)."""


class ScanCooldownError(Exception):
    """Too soon after the previous scan (HTTP 429)."""

    def __init__(self, retry_after: int):
        super().__init__(f"Please wait {retry_after} seconds before starting another scan.")
        self.retry_after = retry_after


class PortScanRefused(Exception):
    """A port scan request that must not run. `status_code` is the HTTP status to answer with."""

    def __init__(self, message: str, status_code: int = 422):
        super().__init__(message)
        self.status_code = status_code


class ScanManager:
    def __init__(self, engine: Engine, timeout_seconds: int, cooldown_seconds: int, mock_mode: bool = False):
        self.engine = engine
        self.mock_mode = mock_mode  # synthetic devices; Nmap and PowerShell are never started
        self.timeout_seconds = timeout_seconds
        self.cooldown = timedelta(seconds=cooldown_seconds)
        self._lock = threading.Lock()  # ponytail: process-wide lock, one app process by design
        self._thread: threading.Thread | None = None
        self._shutting_down = False

    def recover_stale_scans(self) -> int:
        """Mark scans left queued/running by a previous run as failed. Call once at startup."""
        with Session(self.engine) as session:
            unfinished = [ScanStatus.queued, ScanStatus.running]
            stale = [*session.exec(select(Scan).where(Scan.status.in_(unfinished))).all(),
                     *session.exec(select(PortScan).where(PortScan.status.in_(unfinished))).all()]
            for scan in stale:
                scan.status, scan.finished_at, scan.error = ScanStatus.failed, utcnow(), INTERRUPTED
                session.add(scan)
            session.commit()
        if stale:
            logger.warning("Marked %d interrupted scan(s) as failed", len(stale))
        return len(stale)

    def interfaces(self):
        """Network adapters to offer. Mock mode: only the demo network, without running PowerShell."""
        return [mock.MOCK_INTERFACE] if self.mock_mode else detect_interfaces()

    def is_busy(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start_scan(self, network_text: str, profile: str) -> Scan:
        """Validate, create the scan row and start it in the background. Raises InvalidNetworkError,
        ScanBusyError or ScanCooldownError; nothing is started in those cases."""
        with self._lock:
            if self._shutting_down or self.is_busy():
                raise ScanBusyError("A scan is already running.")
            # Only a network this PC is actually connected to (also re-validates private, max /24).
            network = select_network(network_text, self.interfaces())

            now = utcnow()
            with Session(self.engine) as session:
                retry = self._cooldown_remaining(session, now)
                if retry:
                    raise ScanCooldownError(retry)
                scan = Scan(subnet=str(network), profile=profile, status=ScanStatus.running, started_at=now)
                session.add(scan)
                session.commit()
                session.refresh(scan)
                session.expunge(scan)

            self._thread = threading.Thread(target=self._run, args=(scan.id, network, profile),
                                            name=f"scan-{scan.id}", daemon=True)
            self._thread.start()
            return scan

    def start_port_scan(self, device_id: int) -> PortScan:
        """Port discovery of one authorized device. Raises PortScanRefused, ScanBusyError or
        ScanCooldownError; nothing is started in those cases. The device's MAC is confirmed at its
        current IP in the background thread before any port is touched."""
        with self._lock:
            if self._shutting_down or self.is_busy():
                raise ScanBusyError("A scan is already running.")
            now = utcnow()
            with Session(self.engine) as session:
                device = session.get(Device, device_id)
                if device is None:
                    raise PortScanRefused("Device not found.", 404)
                if not device.mac:
                    raise PortScanRefused("This device has no MAC address, so it cannot be identified safely.")
                if not device.is_allowed_for_port_scan:
                    raise PortScanRefused("Port discovery is not allowed for this device. "
                                          "Allow it first on the device page.", 403)
                ip = session.exec(select(Observation.ip).where(Observation.device_id == device_id)
                                  .order_by(Observation.id.desc())).first()
                if ip is None:
                    raise PortScanRefused("This device has no known IP address. Run a network scan first.")
                try:
                    select_network(f"{ip}/32", self.interfaces())
                except InvalidNetworkError:
                    raise PortScanRefused(f"Its last known address {ip} is not on a network this PC is "
                                          "connected to.") from None
                retry = self._cooldown_remaining(session, now)
                if retry:
                    raise ScanCooldownError(retry)
                port_scan = PortScan(device_id=device_id, ip=ip, status=ScanStatus.running, started_at=now)
                session.add(port_scan)
                session.commit()
                session.refresh(port_scan)
                session.expunge(port_scan)
                mac = device.mac

            logger.info("Port scan %s of device %s at %s started", port_scan.id, device_id, ip)
            self._thread = threading.Thread(target=self._run_port_scan, args=(port_scan.id, mac, ip),
                                            name=f"port-scan-{port_scan.id}", daemon=True)
            self._thread.start()
            return port_scan

    def _run_port_scan(self, port_scan_id: int, mac: str, ip: str) -> None:
        try:
            # 1. Confirm that the address still belongs to the authorized device (IPs change).
            discover = mock.mock_discovery if self.mock_mode else run_discovery
            seen = [d for d in discover(IPv4Network(f"{ip}/32"), self.timeout_seconds, "quick") if str(d.ip) == ip]
            if not seen or seen[0].mac is None:
                self._fail(PortScan, port_scan_id,
                           f"Could not confirm the device at {ip}: no MAC address was reported (it may be "
                           "asleep, or the app is not running as Administrator). Nothing was scanned.")
                return
            if seen[0].mac != mac:
                self._fail(PortScan, port_scan_id,
                           f"{ip} now belongs to a different device ({seen[0].mac}). Nothing was scanned.")
                return
            # 2. Only then: the open ports of that one address.
            scan_ports = mock.mock_port_scan if self.mock_mode else run_port_scan
            ports = scan_ports(ip, self.timeout_seconds)
            with Session(self.engine) as session:
                use_write_lock(session)
                try:
                    port_scan = session.get(PortScan, port_scan_id)
                    port_scan.status, port_scan.finished_at = ScanStatus.done, utcnow()
                    session.add(port_scan)
                    session.add_all(OpenPort(port_scan_id=port_scan_id, port=p.port, service=p.service)
                                    for p in ports)
                    session.commit()
                except Exception:
                    session.rollback()
                    raise
            logger.info("Port scan %s finished: %d open port(s)", port_scan_id, len(ports))
        except ScanError as exc:
            self._fail(PortScan, port_scan_id, INTERRUPTED if self._shutting_down else str(exc))
        except Exception:
            logger.exception("Port scan %s failed unexpectedly", port_scan_id)
            self._fail(PortScan, port_scan_id, UNEXPECTED)

    def _cooldown_remaining(self, session: Session, now: datetime) -> int:
        """Seconds until the next scan of either kind may start (shared cooldown)."""
        starts = [session.exec(select(model.started_at).where(model.started_at.is_not(None))
                               .order_by(model.started_at.desc())).first() for model in (Scan, PortScan)]
        starts = [s for s in starts if s is not None]
        if not starts:
            return 0
        last_start = max(starts)
        remaining = (last_start + self.cooldown - now).total_seconds()
        return max(0, math.ceil(remaining))  # round up; 0 once the cooldown is over

    def _run(self, scan_id: int, network, profile: str) -> None:
        try:
            discover = mock.mock_discovery if self.mock_mode else run_discovery
            devices = discover(network, self.timeout_seconds, profile)
            with Session(self.engine) as session:
                record_scan_results(session, scan_id, devices)
            logger.info("Scan %s finished: %d host(s)", scan_id, len(devices))
        except ScanError as exc:
            self._fail(Scan, scan_id, INTERRUPTED if self._shutting_down else str(exc))
        except Exception:
            logger.exception("Scan %s failed unexpectedly", scan_id)
            self._fail(Scan, scan_id, UNEXPECTED)

    def _fail(self, model, scan_id: int, message: str) -> None:
        """Mark a Scan or PortScan row as failed with a safe message."""
        with Session(self.engine) as session:
            scan = session.get(model, scan_id)
            if scan is not None and scan.status in (ScanStatus.queued, ScanStatus.running):
                scan.status, scan.finished_at, scan.error = ScanStatus.failed, utcnow(), message[:500]
                session.add(scan)
                session.commit()
        logger.warning("%s %s failed: %s", model.__name__, scan_id, message)

    def wait(self, timeout: float | None = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout)

    def shutdown(self, timeout: float = 10.0) -> None:
        """Stop accepting scans, kill a running Nmap process and wait briefly for the thread."""
        with self._lock:
            self._shutting_down = True
        if runner.terminate_active_scan():
            logger.warning("Stopped a running scan because the server is shutting down")
        self.wait(timeout)
        self.recover_stale_scans()  # anything still running is marked interrupted
