"""Start and supervise scans: one at a time, with a cooldown, in a background thread.

Lifecycle of a scan row: running -> done (results recorded) or failed (safe error message).
- One scan at a time: a process-wide lock plus "is a scan thread alive?".
- Cooldown: measured from the start time of the newest scan in the database, so it survives restarts.
- Stale recovery: at startup, scans left queued/running by a previous run are marked failed.
- Shutdown: the running Nmap process is killed and the scan is marked failed.
"""

import logging
import math
import threading
from datetime import datetime, timedelta

from sqlalchemy.engine import Engine
from sqlmodel import Session, select

from app.database.engine import utcnow
from app.database.models import Scan, ScanStatus
from app.scanner import mock, runner
from app.scanner.runner import ScanError, run_discovery
from app.scanner.subnet import detect_interfaces, select_network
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
            stale = session.exec(select(Scan).where(Scan.status.in_([ScanStatus.queued, ScanStatus.running]))).all()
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

    def _cooldown_remaining(self, session: Session, now: datetime) -> int:
        last_start = session.exec(select(Scan.started_at).where(Scan.started_at.is_not(None))
                                  .order_by(Scan.started_at.desc())).first()
        if last_start is None:
            return 0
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
            self._fail(scan_id, INTERRUPTED if self._shutting_down else str(exc))
        except Exception:
            logger.exception("Scan %s failed unexpectedly", scan_id)
            self._fail(scan_id, UNEXPECTED)

    def _fail(self, scan_id: int, message: str) -> None:
        with Session(self.engine) as session:
            scan = session.get(Scan, scan_id)
            if scan is not None and scan.status in (ScanStatus.queued, ScanStatus.running):
                scan.status, scan.finished_at, scan.error = ScanStatus.failed, utcnow(), message[:500]
                session.add(scan)
                session.commit()
        logger.warning("Scan %s failed: %s", scan_id, message)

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
